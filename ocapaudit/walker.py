from __future__ import annotations

import os
import stat
import sys
import time
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

from .identity import __version__
from .configuration import CONFIG
from .classify import classify_file
from .findings import reset_findings
from .getcap import read_cap_xattr, run_getcap
from .live_audit import collect_process_findings
from .fstab import collect_mount_findings
from .rule_evaluation import evaluate_caps, evaluate_setuid
from .severity_model import SEVERITIES, sev_at_least, sev_rank
from .ui import progress_bar, stamp

class ScanStats:
    __slots__ = ("files", "dirs", "symlinks", "skipped", "denied", "errors",
                 "caps_found", "suid_found", "sgid_found", "xattr_ok",
                 "xattr_unsupported", "started", "finished")

    def __init__(self) -> None:
        self.files = self.dirs = self.symlinks = 0
        self.skipped = self.denied = self.errors = 0
        self.caps_found = self.suid_found = self.sgid_found = 0
        self.xattr_ok = self.xattr_unsupported = 0
        self.started = time.time()
        self.finished = 0.0

    def as_dict(self) -> Dict[str, Any]:
        return {
            "files": self.files, "dirs": self.dirs, "symlinks": self.symlinks,
            "skipped": self.skipped, "denied": self.denied, "errors": self.errors,
            "caps_found": self.caps_found, "suid_found": self.suid_found,
            "sgid_found": self.sgid_found, "xattr_reads": self.xattr_ok,
            "xattr_unsupported": self.xattr_unsupported,
            "elapsed_sec": round((self.finished or time.time()) - self.started, 3),
        }


def _parse_exclude(raw: str) -> List[str]:
    return [p.strip() for p in (raw or "").split(",") if p.strip()]


def _should_skip(path: str, excludes: List[str]) -> bool:
    for ex in excludes:
        if path == ex or path.startswith(ex.rstrip("/") + "/"):
            return True
    return False


def walk_tree(roots: List[str], *, follow_symlinks: bool = False,
              one_filesystem: bool = True, max_files: int = 2_000_000,
              max_depth: int = 64, excludes: Optional[List[str]] = None,
              progress: bool = False) -> Iterator[Tuple[str, os.stat_result]]:
    """Yield (path, lstat) for regular files under roots. Tolerant of permission errors."""
    excludes = excludes or []
    seen_inodes: Set[Tuple[int, int]] = set()
    n = 0
    for root in roots:
        root = os.path.abspath(os.path.expanduser(root))
        if not os.path.exists(root):
            continue
        try:
            root_st = os.lstat(root)
        except OSError:
            continue
        root_dev = root_st.st_dev
        stack: List[Tuple[str, int]] = [(root, 0)]
        while stack:
            cur, depth = stack.pop()
            if _should_skip(cur, excludes):
                continue
            try:
                with os.scandir(cur) as it:
                    entries = list(it)
            except PermissionError:
                continue
            except OSError:
                continue
            for ent in entries:
                if n >= max_files:
                    return
                try:
                    st = ent.stat(follow_symlinks=False)
                except PermissionError:
                    continue
                except OSError:
                    continue
                path = ent.path
                if _should_skip(path, excludes):
                    continue
                if stat.S_ISLNK(st.st_mode):
                    if follow_symlinks:
                        try:
                            st2 = ent.stat(follow_symlinks=True)
                            if stat.S_ISDIR(st2.st_mode):
                                if one_filesystem and st2.st_dev != root_dev:
                                    continue
                                if depth < max_depth:
                                    stack.append((path, depth + 1))
                            elif stat.S_ISREG(st2.st_mode):
                                key = (st2.st_dev, st2.st_ino)
                                if key not in seen_inodes:
                                    seen_inodes.add(key)
                                    n += 1
                                    yield path, st2
                        except OSError:
                            continue
                    continue
                if stat.S_ISDIR(st.st_mode):
                    if one_filesystem and st.st_dev != root_dev:
                        continue
                    if depth < max_depth:
                        stack.append((path, depth + 1))
                    continue
                if stat.S_ISREG(st.st_mode):
                    key = (st.st_dev, st.st_ino)
                    if key in seen_inodes:
                        continue
                    seen_inodes.add(key)
                    n += 1
                    if progress and n % 2500 == 0:
                        sys.stderr.write(progress_bar(n, max_files, 24, f"{n} files") + "\r")
                        sys.stderr.flush()
                    yield path, st


def scan_paths(paths: List[str], *, caps_only: bool = False, setuid_only: bool = False,
               follow_symlinks: bool = False, one_filesystem: bool = True,
               max_files: int = 2_000_000, max_depth: int = 64,
               excludes: Optional[List[str]] = None,
               use_getcap: bool = True, progress: bool = False,
               preloaded_caps: Optional[Dict[str, Dict[str, Any]]] = None
               ) -> Dict[str, Any]:
    """Scan paths for capabilities + setuid/setgid. Returns a report dict."""
    reset_findings()
    stats = ScanStats()
    findings: List[Dict[str, Any]] = []
    cap_index: Dict[str, Dict[str, Any]] = dict(preloaded_caps or {})
    suid_index: List[Dict[str, Any]] = []
    excludes = excludes if excludes is not None else _parse_exclude(CONFIG.get("exclude", ""))

    # Prefer direct xattr; fall back to getcap for whole trees if xattr unsupported.
    xattr_supported = hasattr(os, "getxattr")
    getcap_cache: Dict[str, Dict[str, Any]] = {}
    tried_getcap = False
    walked: Set[str] = set()

    for path, st in walk_tree(paths, follow_symlinks=follow_symlinks,
                              one_filesystem=one_filesystem, max_files=max_files,
                              max_depth=max_depth, excludes=excludes, progress=progress):
        stats.files += 1
        meta = classify_file(path, st)
        if meta.get("error"):
            stats.errors += 1
            continue
        if meta.get("is_setuid"):
            stats.suid_found += 1
        if meta.get("is_setgid"):
            stats.sgid_found += 1

        caps_rec: Optional[Dict[str, Any]] = None
        if not setuid_only:
            if path in cap_index:
                caps_rec = cap_index[path]
                walked.add(path)
            elif xattr_supported:
                caps_rec, status = read_cap_xattr(path, follow=False)
                if status == "ok":
                    stats.xattr_ok += 1
                elif status == "unsupported":
                    stats.xattr_unsupported += 1
                    xattr_supported = False
                elif status == "denied":
                    stats.denied += 1
                elif status == "malformed":
                    caps_rec = caps_rec  # already set
                elif status == "error":
                    stats.errors += 1
            if caps_rec is None and not xattr_supported and use_getcap and not tried_getcap:
                # Bulk getcap once per top-level path
                tried_getcap = True
                getcap_cache = run_getcap(paths)
                cap_index.update(getcap_cache)
                caps_rec = cap_index.get(path)
            elif caps_rec is None and path in getcap_cache:
                caps_rec = getcap_cache[path]
            if caps_rec:
                cap_index[path] = caps_rec
                stats.caps_found += 1

        if not caps_only and (meta.get("is_setuid") or meta.get("is_setgid")):
            suid_index.append({"path": path, **{k: meta[k] for k in
                              ("mode_oct", "uid", "gid", "kind", "interpreter",
                               "shebang", "is_setuid", "is_setgid", "owner_root",
                               "world_writable", "group_writable", "user_owned", "size")}})
            findings.extend(evaluate_setuid(path, meta))

        if not setuid_only and caps_rec:
            findings.extend(evaluate_caps(path, meta, caps_rec))

    if progress:
        sys.stderr.write("\r" + " " * 60 + "\r")
        sys.stderr.flush()

    if not setuid_only:
        # entries of a dump whose files are not here: judged by path and capabilities
        for path, rec in (preloaded_caps or {}).items():
            if path not in walked:
                stats.caps_found += 1
                findings.extend(evaluate_caps(path, classify_file(""), rec))

    stats.finished = time.time()
    return {
        "tool": "OCapAudit",
        "version": __version__,
        "timestamp": stamp(utc=True),
        "paths": list(paths),
        "options": {
            "caps_only": caps_only, "setuid_only": setuid_only,
            "follow_symlinks": follow_symlinks, "one_filesystem": one_filesystem,
            "max_files": max_files, "max_depth": max_depth, "excludes": excludes,
            "use_getcap": use_getcap,
        },
        "stats": stats.as_dict(),
        "findings": findings,
        "capabilities": {p: {k: v for k, v in rec.items() if k != "raw_hex" or True}
                         for p, rec in cap_index.items()},
        "setuid": suid_index,
    }


def scan_single_path(path: str, **kw: Any) -> Dict[str, Any]:
    path = os.path.abspath(os.path.expanduser(path))
    if os.path.isdir(path):
        return scan_paths([path], **kw)
    # Single file
    reset_findings()
    findings: List[Dict[str, Any]] = []
    cap_index: Dict[str, Dict[str, Any]] = {}
    suid_index: List[Dict[str, Any]] = []
    stats = ScanStats()
    try:
        st = os.lstat(path)
    except OSError as e:
        return {"tool": "OCapAudit", "version": __version__, "timestamp": stamp(utc=True),
                "paths": [path], "stats": stats.as_dict(), "findings": [],
                "capabilities": {}, "setuid": [], "error": str(e)}
    meta = classify_file(path, st)
    stats.files = 1
    caps_rec, status = read_cap_xattr(path)
    if status == "ok" and caps_rec:
        cap_index[path] = caps_rec
        stats.caps_found = 1
        findings.extend(evaluate_caps(path, meta, caps_rec))
    elif status == "malformed" and caps_rec:
        findings.extend(evaluate_caps(path, meta, caps_rec))
    if meta.get("is_setuid") or meta.get("is_setgid"):
        if meta.get("is_setuid"):
            stats.suid_found = 1
        if meta.get("is_setgid"):
            stats.sgid_found = 1
        suid_index.append({"path": path, **{k: meta[k] for k in
                          ("mode_oct", "uid", "gid", "kind", "interpreter",
                           "shebang", "is_setuid", "is_setgid", "owner_root",
                           "world_writable", "group_writable", "user_owned", "size")}})
        findings.extend(evaluate_setuid(path, meta))
    # getcap fallback for a single file
    if not cap_index and CONFIG.get("use_getcap", True):
        gc = run_getcap([path])
        if path in gc:
            cap_index[path] = gc[path]
            stats.caps_found = 1
            findings.extend(evaluate_caps(path, meta, gc[path]))
    stats.finished = time.time()
    return {
        "tool": "OCapAudit", "version": __version__, "timestamp": stamp(utc=True),
        "paths": [path], "stats": stats.as_dict(), "findings": findings,
        "capabilities": cap_index, "setuid": suid_index,
    }


def enrich_report(report: Dict[str, Any], *, check_mounts: bool = True,
                  check_processes: bool = False, root: str = "/") -> Dict[str, Any]:
    """Add mount / process findings to an existing report."""
    extra: List[Dict[str, Any]] = []
    if check_mounts and CONFIG.get("check_mounts", True):
        extra.extend(collect_mount_findings(root=root))
    if check_processes and CONFIG.get("check_processes", True) and root in ("/", ""):
        extra.extend(collect_process_findings())
    if extra:
        report.setdefault("findings", []).extend(extra)
    report["findings"] = sort_findings(report.get("findings") or [])
    report["summary"] = summarise(report)
    return report


def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-sev_rank(f.get("severity", "info")),
                                           f.get("rule_id", ""), f.get("path", "")))


def summarise(report: Dict[str, Any]) -> Dict[str, Any]:
    counts = {s: 0 for s in SEVERITIES}
    by_rule: Dict[str, int] = {}
    for f in report.get("findings") or []:
        s = (f.get("severity") or "info").lower()
        counts[s] = counts.get(s, 0) + 1
        by_rule[f.get("rule_id", "?")] = by_rule.get(f.get("rule_id", "?"), 0) + 1
    score = 100.0
    for s, n in counts.items():
        score -= {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}.get(s, 0) * n
    score = max(0.0, round(score, 1))
    grade = "A"
    if counts.get("critical", 0):
        grade = "F"
    elif counts.get("high", 0) >= 5:
        grade = "D"
    elif counts.get("high", 0):
        grade = "C"
    elif counts.get("medium", 0) >= 5:
        grade = "C"
    elif counts.get("medium", 0):
        grade = "B"
    elif score >= 95:
        grade = "A+"
    return {
        "total": sum(counts.values()),
        "by_severity": counts,
        "by_rule": by_rule,
        "score": score,
        "grade": grade,
        "caps": len(report.get("capabilities") or {}),
        "setuid": len(report.get("setuid") or {}),
    }


def filter_findings(findings: List[Dict[str, Any]], min_severity: str = "info",
                    rule_ids: Optional[Set[str]] = None) -> List[Dict[str, Any]]:
    out = []
    for f in findings:
        if not sev_at_least(f.get("severity", "info"), min_severity):
            continue
        if rule_ids and f.get("rule_id") not in rule_ids:
            continue
        out.append(f)
    return out


def worst_severity(findings: List[Dict[str, Any]]) -> str:
    if not findings:
        return "info"
    return max(findings, key=lambda f: sev_rank(f.get("severity", "info"))).get("severity", "info")


def fail_on_hit(findings: List[Dict[str, Any]], threshold: str) -> bool:
    return sev_at_least(worst_severity(findings), threshold)
