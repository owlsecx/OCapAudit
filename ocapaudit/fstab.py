from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Set

from .rule_evaluation import _emit

_USER_MOUNT_PREFIXES = ("/home", "/tmp", "/var/tmp", "/dev/shm", "/run/user",
                        "/media", "/mnt", "/var/lib/lxcfs")


def _parse_mount_line(line: str, style: str) -> Optional[Dict[str, str]]:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    if style == "fstab":
        # fs_spec fs_file fs_vfstype fs_mntops …
        parts = line.split()
        if len(parts) < 4:
            return None
        return {"device": parts[0], "target": parts[1], "fstype": parts[2], "options": parts[3]}
    if style == "mtab" or style == "mountinfo":
        # mtab: device target fstype opts …
        parts = line.split()
        if len(parts) < 4:
            return None
        return {"device": parts[0], "target": parts[1], "fstype": parts[2], "options": parts[3]}
    return None


def parse_fstab(text: str) -> List[Dict[str, str]]:
    return [m for m in (_parse_mount_line(l, "fstab") for l in text.splitlines()) if m]


def parse_proc_mounts(text: str) -> List[Dict[str, str]]:
    return [m for m in (_parse_mount_line(l, "mtab") for l in text.splitlines()) if m]


def parse_mountinfo(text: str) -> List[Dict[str, str]]:
    """Parse /proc/self/mountinfo (more fields; options at field 6, optional fields, '-')."""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 10:
            continue
        try:
            sep = parts.index("-")
        except ValueError:
            continue
        target = parts[4]
        opts = parts[5]
        fstype = parts[sep + 1] if sep + 1 < len(parts) else ""
        device = parts[sep + 2] if sep + 2 < len(parts) else ""
        out.append({"device": device, "target": target, "fstype": fstype, "options": opts})
    return out


def evaluate_mounts(mounts: List[Dict[str, str]], source: str = "fstab") -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    skip_fs = {"proc", "sysfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "bpf",
               "pstore", "securityfs", "debugfs", "tracefs", "hugetlbfs", "mqueue",
               "configfs", "fusectl", "binfmt_misc", "autofs", "rpc_pipefs", "nfsd",
               "overlay", "squashfs"}
    for m in mounts:
        target = m.get("target") or ""
        fstype = (m.get("fstype") or "").lower()
        opts = (m.get("options") or "").lower().split(",")
        if not target or target == "none" or fstype in skip_fs:
            continue
        # Is this a user-content mount?
        interesting = target in ("/tmp", "/var/tmp", "/dev/shm", "/home") or \
            any(target.startswith(p + "/") or target == p for p in _USER_MOUNT_PREFIXES)
        if not interesting:
            continue
        key = target + "|" + source
        if key in seen:
            continue
        seen.add(key)
        if "nosuid" not in opts:
            findings.append(_emit(
                "MOUNT-MISSING-NOSUID", target,
                f"{source}: {m.get('device')} on {target} type={fstype} "
                f"opts={m.get('options')} — missing nosuid",
            ))
    return findings


def collect_mount_findings(root: str = "/") -> List[Dict[str, Any]]:
    """Read fstab + live mounts (when root is live '/') and evaluate."""
    findings: List[Dict[str, Any]] = []
    # fstab (works for offline images too when root points at the image)
    for rel in ("etc/fstab", "/etc/fstab"):
        p = rel if os.path.isabs(rel) and root in ("/", "") else os.path.join(root, "etc/fstab")
        try:
            text = open(p, "r", encoding="utf-8", errors="replace").read()
            findings.extend(evaluate_mounts(parse_fstab(text), source=f"fstab:{p}"))
            break
        except OSError:
            continue
    if root in ("/", ""):
        for proc_path, parser, label in (
            ("/proc/self/mountinfo", parse_mountinfo, "mountinfo"),
            ("/proc/mounts", parse_proc_mounts, "mounts"),
        ):
            try:
                text = open(proc_path, "r", encoding="utf-8", errors="replace").read()
                findings.extend(evaluate_mounts(parser(text), source=label))
                break
            except OSError:
                continue
    return findings
