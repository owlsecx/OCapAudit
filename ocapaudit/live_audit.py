from __future__ import annotations

import os
import re
from typing import Any, Dict, List

from .capabilities import mask_to_caps
from .rule_evaluation import _emit

_CAP_HEX_RE = re.compile(r"^(CapInh|CapPrm|CapEff|CapBnd|CapAmb):\s*([0-9a-fA-F]+)\s*$")


def parse_proc_status_caps(text: str) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for line in text.splitlines():
        m = _CAP_HEX_RE.match(line)
        if m:
            out[m.group(1)] = int(m.group(2), 16)
    return out


def evaluate_process_caps(pid: int, uid: int, name: str,
                          caps: Dict[str, int]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    path = f"/proc/{pid}"
    label = f"pid={pid} uid={uid} name={name}"
    amb = caps.get("CapAmb", 0)
    inh = caps.get("CapInh", 0)
    prm = caps.get("CapPrm", 0)
    if amb:
        findings.append(_emit(
            "PROC-AMBIENT", path,
            f"{label} CapAmb={mask_to_caps(amb) or hex(amb)}",
            extra={"pid": pid, "uid": uid, "comm": name,
                   "CapAmb": amb, "CapAmb_caps": mask_to_caps(amb)},
        ))
    if inh:
        findings.append(_emit(
            "PROC-INHERITABLE", path,
            f"{label} CapInh={mask_to_caps(inh) or hex(inh)}",
            extra={"pid": pid, "uid": uid, "comm": name,
                   "CapInh": inh, "CapInh_caps": mask_to_caps(inh)},
        ))
    if uid != 0 and bin(prm).count("1") >= 20:
        findings.append(_emit(
            "PROC-FULLCAP", path,
            f"{label} CapPrm has {bin(prm).count('1')} bits set ({mask_to_caps(prm)[:12]}…)",
            extra={"pid": pid, "uid": uid, "comm": name,
                   "CapPrm": prm, "CapPrm_caps": mask_to_caps(prm)},
        ))
    return findings


def collect_process_findings() -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    try:
        pids = [d for d in os.listdir("/proc") if d.isdigit()]
    except OSError:
        return findings
    for d in pids:
        base = f"/proc/{d}"
        try:
            with open(base + "/status", "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        caps = parse_proc_status_caps(text)
        if not caps:
            continue
        uid = -1
        name = "?"
        for line in text.splitlines():
            if line.startswith("Uid:"):
                try:
                    uid = int(line.split()[1])
                except (IndexError, ValueError):
                    pass
            elif line.startswith("Name:"):
                name = line.split(":", 1)[1].strip()
        # Skip kernel threads (no CapAmb etc. usually still present as ffff…)
        # Only report interesting cases.
        if not (caps.get("CapAmb") or caps.get("CapInh") or
                (uid != 0 and bin(caps.get("CapPrm", 0)).count("1") >= 20)):
            continue
        findings.extend(evaluate_process_caps(int(d), uid, name, caps))
    return findings
