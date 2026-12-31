from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List

from .ansi import C, color
from .walker import sort_findings
from .capabilities import CAPABILITIES, CAP_BY_NAME, DANGEROUS_CAPS
from .severity_model import sev_label
from .ui import ok, print_header, section, table, wrap_print

CWE_CATALOG: Dict[str, Dict[str, str]] = {
    "CWE-250": {
        "name": "Execution with Unnecessary Privileges",
        "desc": ("The product performs an operation at a privilege level higher "
                 "than the minimum required, simplifying exploit of other weaknesses."),
    },
    "CWE-273": {
        "name": "Improper Check for Dropped Privileges",
        "desc": ("The product attempts to drop privileges but does not check or "
                 "correctly handle failure, or retains elevated bits (setuid) unexpectedly."),
    },
    "CWE-732": {
        "name": "Incorrect Permission Assignment for Critical Resource",
        "desc": ("A critical resource is assigned incorrect permissions, allowing "
                 "unexpected actors to read or modify it (writable setuid / caps)."),
    },
    "CWE-345": {
        "name": "Insufficient Verification of Data Authenticity",
        "desc": ("Malformed capability xattrs are not authenticated; treat as suspect."),
    },
}


MITRE_CATALOG: Dict[str, Dict[str, str]] = {
    "T1548": {
        "name": "Abuse Elevation Control Mechanism",
        "url": "https://attack.mitre.org/techniques/T1548/",
        "desc": ("Adversaries may circumvent mechanisms designed to control elevate "
                 "privileges to gain higher-level permissions."),
    },
    "T1548.001": {
        "name": "Setuid and Setgid",
        "url": "https://attack.mitre.org/techniques/T1548/001/",
        "desc": ("Adversaries may perform shell escapes or exploit programs with "
                 "setuid/setgid bits to get elevated privileges."),
    },
}


def describe_cwe(cwe: str) -> str:
    e = CWE_CATALOG.get(cwe, {})
    if not e:
        return cwe
    return f"{cwe} — {e['name']}: {e['desc']}"


def describe_mitre(tech: str) -> str:
    e = MITRE_CATALOG.get(tech, {})
    if not e:
        return tech
    return f"{tech} — {e['name']} ({e.get('url', '')})"


def remediation_for_path(path: str, kind: str = "caps") -> List[str]:
    """Return advisory remediation command lines for a path (never executed)."""
    cmds = []
    if kind in ("caps", "both"):
        cmds.append(f"setcap -r {sh_quote(path)}")
        cmds.append(f"# or: setfattr -x security.capability {sh_quote(path)}")
    if kind in ("setuid", "both"):
        cmds.append(f"chmod u-s,g-s {sh_quote(path)}")
    cmds.append(f"# verify: getcap {sh_quote(path)} ; stat -c '%a %U:%G %n' {sh_quote(path)}")
    return cmds


def sh_quote(s: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_./:@%+=,-]+", s or ""):
        return s
    return "'" + (s or "").replace("'", "'\"'\"'") + "'"


def fingerprint_report(report: Dict[str, Any]) -> str:
    """Stable hash of finding identities (rule+path+severity)."""
    lines = sorted(
        f"{f.get('rule_id')}|{f.get('path')}|{f.get('severity')}"
        for f in (report.get("findings") or [])
    )
    h = hashlib.sha256("\n".join(lines).encode()).hexdigest()
    return h


def top_actions(report: Dict[str, Any], n: int = 8) -> List[Dict[str, Any]]:
    findings = sort_findings(report.get("findings") or [])
    out = []
    seen = set()
    for f in findings:
        if f.get("severity") in ("info",):
            continue
        key = f.get("path") or f.get("rule_id")
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
        if len(out) >= n:
            break
    return out


def render_top_actions(report: Dict[str, Any], n: int = 8) -> None:
    acts = top_actions(report, n)
    section(f"Top {len(acts)} remediation actions (advisory)")
    if not acts:
        ok("Nothing to remediate.")
        return
    for i, f in enumerate(acts, 1):
        print(f"  {color(str(i)+'.', C.CYAN)} {sev_label(f['severity'])} "
              f"{f.get('rule_id')}  {f.get('path')}")
        if f.get("remediation"):
            wrap_print(f["remediation"], indent=6, clr=C.GREEN)


CAP_LORE: Dict[str, str] = {
    "cap_sys_admin":  "the new root — mount, bpf legacy, namespaces, cgroup release_agent",
    "cap_sys_ptrace": "ptrace any process; inject into root daemons",
    "cap_dac_override": "bypass DAC — write /etc/passwd, sudoers, authorized_keys",
    "cap_setuid":     "arbitrary setuid(0) — instant root shell",
    "cap_setgid":     "arbitrary setgid/setgroups — join shadow/disk/docker",
    "cap_fowner":     "chmod/chown any file — flip setuid bits",
    "cap_sys_module": "load malicious kernel modules",
    "cap_sys_rawio":  "ioperm/iopl, /dev/mem, raw disks",
    "cap_net_admin":  "routes, firewall, interfaces — MITM / disable FW",
    "cap_setfcap":    "grant any capability to any file — root-equivalent",
}


def explain_cap(name: str) -> str:
    n = name.lower().strip()
    if n in CAP_LORE:
        return CAP_LORE[n]
    idx = CAP_BY_NAME.get(n)
    if idx is not None:
        return CAPABILITIES[idx][2]
    return f"Unknown capability '{name}'."


def render_cap_catalogue() -> None:
    print_header("Linux Capability Catalogue")
    rows = [[str(n), *CAPABILITIES[n][:2], CAPABILITIES[n][2][:48]]
            for n in sorted(CAPABILITIES)]
    table(["#", "Name", "Tier", "Description"], rows, max_col=48)
    section("Dangerous set")
    for n in sorted(DANGEROUS_CAPS):
        print(f"  {color('•', C.RED)} {color(n, C.ORANGE)} — {explain_cap(n)}")
