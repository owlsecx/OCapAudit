from __future__ import annotations

from .compare import DIFF_FORMATS, compare_reports, read_report, render_comparison
from .accepted import load_accepted
from .accepted import apply_accepted
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import app as ui
from .identity import __author__, __license__, __version__, __website__
from .ansi import C, color
from .app import __edition__
from .configuration import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo import run_demo
from .walker import _parse_exclude, enrich_report, scan_paths, scan_single_path, sort_findings, summarise
from .getcap import parse_getcap_output, parse_xattr_dump, read_cap_xattr
from .capabilities import DANGEROUS_CAPS, caps_to_mask
from .live_audit import collect_process_findings
from .fstab import collect_mount_findings
from .rendering import render_findings, render_report, render_rules, render_summary, report_to_txt
from .ruleset import RULES, RULES_BY_ID
from .save import diff_baseline, load_baseline, offer_clipboard, offer_export, offer_save, render_diff, save_baseline
from .severity_model import sev_label
from .ui import ask, confirm, err, hint, info, ok, print_header, run_with_spinner, section, stamp, warn, wrap_print
from .xattr import CapDecodeError, decode_vfs_cap, encode_vfs_cap

_LAST: Dict[str, Any] = {"report": None}


def _remember(rep: Dict[str, Any]) -> None:
    _LAST["report"] = rep


def _ask_paths(default: Optional[str] = None) -> List[str]:
    raw = ask("Scan path(s), comma-separated",
              default or CONFIG.get("scan_paths", "/usr,/bin,/sbin,/opt"))
    paths = [p.strip() for p in raw.split(",") if p.strip()]
    return [os.path.abspath(os.path.expanduser(p)) for p in paths]


def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return dict(rep, min_severity=CONFIG.get("min_severity", "info"))


def _do_scan(paths: List[str], *, caps_only: bool = False, setuid_only: bool = False,
             check_mounts: bool = True, check_processes: bool = False) -> Dict[str, Any]:
    excludes = _parse_exclude(CONFIG.get("exclude", ""))
    info(f"Scanning {', '.join(paths)}")
    hint("Read-only — no setcap/chmod will be applied.")

    def _work() -> Dict[str, Any]:
        rep = scan_paths(
            paths,
            caps_only=caps_only,
            setuid_only=setuid_only,
            follow_symlinks=bool(CONFIG.get("follow_symlinks")),
            one_filesystem=bool(CONFIG.get("one_filesystem", True)),
            max_files=int(CONFIG.get("max_files", 2_000_000)),
            max_depth=int(CONFIG.get("max_depth", 64)),
            excludes=excludes,
            use_getcap=bool(CONFIG.get("use_getcap", True)),
            progress=sys.stderr.isatty() and not ui._NO_COLOR,
        )
        root_hint = paths[0] if len(paths) == 1 else "/"
        # For live scans use "/"; for a single offline image root, pass it through.
        live = all(os.path.abspath(p).startswith(("/usr", "/bin", "/sbin", "/opt",
                                                   "/lib", "/home", "/tmp", "/var",
                                                   "/etc", "/snap")) or p == "/"
                   for p in paths)
        return enrich_report(
            rep,
            check_mounts=check_mounts and not caps_only and not setuid_only,
            check_processes=check_processes and live,
            root="/" if live else (paths[0] if paths else "/"),
        )

    return run_with_spinner("Walking filesystem & decoding capabilities…", _work)


def module_full_scan() -> None:
    print_header("Full Capabilities + SetUID Audit")
    paths = _ask_paths()
    if not paths:
        err("No paths."); return
    procs = confirm("Also audit live process ambient/inheritable caps?", default=False)
    rep = _do_scan(paths, check_mounts=True, check_processes=procs)
    rep = _without_accepted(rep)
    _remember(rep)
    render_report(rep, min_severity=CONFIG.get("min_severity", "info"))
    offer_export(rep, label="full")
    offer_clipboard(report_to_txt(rep))


def module_caps_only() -> None:
    print_header("Capabilities-Only Scan")
    paths = _ask_paths()
    if not paths:
        err("No paths."); return
    rep = _do_scan(paths, caps_only=True, check_mounts=False, check_processes=False)
    rep = _without_accepted(rep)
    _remember(rep)
    render_report(rep, min_severity=CONFIG.get("min_severity", "info"))
    offer_export(rep, label="caps")


def module_setuid_only() -> None:
    print_header("SetUID / SetGID-Only Scan")
    paths = _ask_paths()
    if not paths:
        err("No paths."); return
    rep = _do_scan(paths, setuid_only=True, check_mounts=False, check_processes=False)
    rep = _without_accepted(rep)
    _remember(rep)
    render_report(rep, min_severity=CONFIG.get("min_severity", "info"))
    offer_export(rep, label="setuid")


def module_offline_image() -> None:
    print_header("Offline Image / Chroot Audit")
    hint("Point --root at a mounted disk image, chroot, or container rootfs.")
    root = ask("Image root directory", "/mnt/image")
    root = os.path.abspath(os.path.expanduser(root))
    if not os.path.isdir(root):
        err(f"Not a directory: {root}"); return
    # Common subtrees inside an image
    sub = ask("Subtrees (relative, comma-separated)", "usr,bin,sbin,opt,lib")
    paths = [os.path.join(root, s.strip().lstrip("/")) for s in sub.split(",") if s.strip()]
    paths = [p for p in paths if os.path.isdir(p)] or [root]
    # Optional getcap/getfattr dump
    dump = ask("Optional caps dump file (getfattr -d -m ^security\\.capability -R)", "")
    preloaded = {}
    if dump and os.path.isfile(dump):
        try:
            preloaded = parse_xattr_dump(Path(dump).read_text(encoding="utf-8", errors="replace"),
                                         root=root)
            ok(f"Preloaded {len(preloaded)} capability records from dump")
        except OSError as e:
            warn(f"Could not read dump: {e}")
    excludes = _parse_exclude(CONFIG.get("exclude", ""))
    rep = run_with_spinner(
        f"Auditing offline image at {root}…",
        lambda: enrich_report(
            scan_paths(paths, follow_symlinks=False, one_filesystem=False,
                       max_files=int(CONFIG.get("max_files", 2_000_000)),
                       max_depth=int(CONFIG.get("max_depth", 64)),
                       excludes=excludes, use_getcap=False,
                       progress=sys.stderr.isatty() and not ui._NO_COLOR,
                       preloaded_caps=preloaded),
            check_mounts=True, check_processes=False, root=root,
        ),
    )
    rep = _without_accepted(rep)
    _remember(rep)
    render_report(rep, min_severity=CONFIG.get("min_severity", "info"))
    offer_export(rep, label="offline")


def module_single_path() -> None:
    print_header("Inspect a Single Path")
    p = ask("File or directory")
    if not p:
        err("No path."); return
    p = os.path.abspath(os.path.expanduser(p))
    if os.path.isdir(p):
        rep = _do_scan([p])
    else:
        rep = scan_single_path(p)
        rep["summary"] = summarise(rep)
    rep = _without_accepted(rep)
    _remember(rep)
    render_report(rep, min_severity="info", verbose=True)
    offer_export(rep, label="path")


def module_mounts() -> None:
    print_header("Mount / fstab nosuid Audit")
    root = ask("Root (live '/' or image root)", "/")
    findings = collect_mount_findings(root=root)
    rep = {
        "tool": "OCapAudit", "version": __version__, "timestamp": stamp(utc=True),
        "paths": [root], "findings": sort_findings(findings),
        "capabilities": {}, "setuid": [], "stats": {"files": 0},
    }
    rep["summary"] = summarise(rep)
    rep = _without_accepted(rep)
    _remember(rep)
    render_findings(rep, min_severity="info")
    if not findings:
        ok("All interesting mounts already use nosuid (or none found).")
    offer_export(rep, label="mounts")


def module_processes() -> None:
    print_header("Live Process Ambient / Inheritable Caps")
    hint("Reads /proc/<pid>/status CapAmb / CapInh / CapPrm (requires ptrace scope).")
    findings = collect_process_findings()
    rep = {
        "tool": "OCapAudit", "version": __version__, "timestamp": stamp(utc=True),
        "paths": ["/proc"], "findings": sort_findings(findings),
        "capabilities": {}, "setuid": [], "stats": {"files": 0},
    }
    rep["summary"] = summarise(rep)
    rep = _without_accepted(rep)
    _remember(rep)
    render_findings(rep, min_severity="info")
    if not findings:
        ok("No ambient / inheritable / full-cap process findings.")
    offer_export(rep, label="procs")


def module_decode() -> None:
    print_header("Decode a security.capability Blob")
    print()
    print(f"  {color('[1]', C.GREEN)}  Hex string (0x… or raw hex)")
    print(f"  {color('[2]', C.GREEN)}  Read xattr from a live file")
    print(f"  {color('[3]', C.GREEN)}  Paste getcap line(s)")
    print(f"  {color('[4]', C.GREEN)}  Build a blob (encode)")
    ch = ask("Choose", "1")
    if ch == "1":
        hx = ask("Hex").strip().lower().replace("0x", "").replace(" ", "")
        try:
            blob = bytes.fromhex(hx)
            d = decode_vfs_cap(blob)
            section("Decoded")
            for k in ("version", "effective", "rootid", "text", "permitted_caps",
                      "inheritable_caps", "magic", "raw_hex"):
                print(f"  {color(k+':', C.DIM)} {d.get(k)}")
        except (ValueError, CapDecodeError) as e:
            err(str(e))
    elif ch == "2":
        p = ask("File path")
        d, status = read_cap_xattr(os.path.expanduser(p))
        info(f"status={status}")
        if d:
            for k, v in d.items():
                print(f"  {color(str(k)+':', C.DIM)} {v}")
        else:
            warn("No capability xattr.")
    elif ch == "3":
        hint("Paste getcap output, end with an empty line:")
        lines = []
        while True:
            try:
                ln = input()
            except EOFError:
                break
            if not ln.strip():
                break
            lines.append(ln)
        parsed = parse_getcap_output("\n".join(lines))
        for p, rec in parsed.items():
            print(f"  {p}: {rec.get('text')}  perm={rec.get('permitted_caps')}")
        if not parsed:
            warn("Nothing parsed.")
    elif ch == "4":
        names = ask("Capabilities (comma-separated)", "cap_net_raw")
        eff = confirm("Effective?", default=True)
        ver = int(ask("Version (1/2/3)", "2") or "2")
        rootid = int(ask("rootid (v3 only)", "0") or "0")
        blob = encode_vfs_cap(caps_to_mask(names.split(",")), effective=eff,
                              version=ver, rootid=rootid)
        ok(f"blob ({len(blob)} bytes): 0x{blob.hex()}")
        d = decode_vfs_cap(blob)
        info(f"text: {d['text']}")
    else:
        err("Invalid choice.")


def module_rules() -> None:
    render_rules()
    print()
    if confirm("Show full description of a rule?", default=False):
        rid = ask("Rule ID (e.g. CAP-SETUID-EQUIV)").strip().upper()
        r = RULES_BY_ID.get(rid) or RULES_BY_ID.get(rid.replace("_", "-"))
        # allow soft match
        if not r:
            for cand in RULES:
                if cand.id.upper() == rid or cand.id.replace("-", "") == rid.replace("-", ""):
                    r = cand
                    break
        if not r:
            err("Unknown rule."); return
        section(r.id)
        print(f"  {color('name', C.DIM)}     {r.name}")
        print(f"  {color('severity', C.DIM)} {sev_label(r.severity)}")
        print(f"  {color('cwe', C.DIM)}      {r.cwe}")
        print(f"  {color('mitre', C.DIM)}    {r.mitre}")
        print(f"  {color('category', C.DIM)} {r.category}")
        wrap_print(r.description, indent=2, clr=C.WHITE)
        print(f"  {color('remediate', C.DIM)}")
        wrap_print(r.remediation, indent=4, clr=C.GREEN)


def module_baseline() -> None:
    print_header("Baseline / Diff")
    print()
    print(f"  {color('[1]', C.GREEN)}  Save baseline from last scan")
    print(f"  {color('[2]', C.GREEN)}  Diff a baseline against a new scan")
    print(f"  {color('[3]', C.GREEN)}  Diff a baseline against the last scan")
    ch = ask("Choose", "1")
    if ch == "1":
        rep = _LAST.get("report")
        if not rep:
            warn("No scan in memory — running a quick scan first.")
            paths = _ask_paths()
            if not paths:
                return
            rep = _do_scan(paths)
            _remember(rep)
        p = save_baseline(rep)
        if p:
            ok(f"Baseline saved → {p}")
    elif ch in ("2", "3"):
        bp = ask("Baseline JSON path")
        base = load_baseline(bp)
        if not base:
            return
        if ch == "2":
            paths = _ask_paths()
            if not paths:
                return
            rep = _do_scan(paths)
            _remember(rep)
        else:
            rep = _LAST.get("report")
            if not rep:
                err("No last scan."); return
        d = diff_baseline(base, rep)
        render_diff(d)
        offer_save(json.dumps(d, indent=2, default=str),
                   f"ocapaudit-diff-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json",
                   ask_first=True)
    else:
        err("Invalid choice.")


def module_demo() -> None:
    print_header("Demo / Self-Test")
    keep = confirm("Keep the temporary demo tree after the run?", default=False)
    rc = run_demo(keep=keep)
    if rc == 0:
        ok("Self-test exit code 0")
    else:
        err(f"Self-test exit code {rc}")


def module_export_last() -> None:
    print_header("Export Last Report")
    rep = _LAST.get("report")
    if not rep:
        err("No report in memory — run a scan first.")
        return
    render_summary(rep)
    offer_export(rep, label="last")
    offer_clipboard(report_to_txt(rep))


def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OCapAudit; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_comparison(diff)
    offer_save(DIFF_FORMATS["html"](diff), "ocapaudit-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                elif isinstance(cur, int):
                    nv = int(v)
                    if k in ("max_files", "max_depth") and nv < 1:
                        raise ValueError("must be ≥ 1")
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")


def module_about() -> None:
    print_header("About OCapAudit")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Python  : {sys.version.split()[0]}")
    print()
    section("What it audits")
    hint("File capabilities (security.capability xattr v1/v2/v3) via os.getxattr")
    hint("Optional getcap -r fallback (read-only subprocess)")
    hint("SetUID / SetGID mode bits, interpreters, scripts, GTFOBins")
    hint("fstab / mountinfo missing nosuid on user-content mounts")
    hint("Live process CapAmb / CapInh / CapPrm")
    print()
    section("Safety")
    hint("Strictly read-only. Remediation (setcap -r / chmod) is printed, never applied.")
    hint("Maps to CWE-250 / CWE-273 / CWE-732 and MITRE ATT&CK T1548.")
    print()
    section(f"Ruleset ({len(RULES)} rules)")
    for r in RULES:
        print(f"  │ {color(r.id, C.CYAN):<28} {sev_label(r.severity)} {r.name[:40]}")
    print()
    section("Dangerous capabilities")
    wrap_print(", ".join(sorted(DANGEROUS_CAPS)), indent=4, clr=C.ORANGE)
