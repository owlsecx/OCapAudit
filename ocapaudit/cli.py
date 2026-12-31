from __future__ import annotations

from .compare import show_diff
from .compare import read_report
from .compare import compare_reports
from .accepted import apply_accepted
from .accepted import load_accepted
from .ansi import _strip_ansi
import io
import contextlib
import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import app as ui
from .identity import __version__
from .app import __edition__, set_no_color
from .configuration import CONFIG
from .demo import run_demo
from .walker import _parse_exclude, enrich_report, fail_on_hit, filter_findings, scan_paths, sort_findings, summarise, worst_severity
from .getcap import parse_getcap_output, parse_xattr_dump
from .capabilities import caps_to_mask
from .live_audit import collect_process_findings
from .fstab import collect_mount_findings
from .rendering import _EXPORTERS, export_report, render_report, render_rules
from .ruleset import RULES
from .save import diff_baseline, load_baseline, render_diff, save_baseline
from .severity_model import SEVERITIES
from .ui import info, stamp
from .xattr import CapDecodeError, decode_vfs_cap, encode_vfs_cap

_EPILOG = """examples:
  OCapAudit --scan                                 audit default paths
  OCapAudit --root /mnt/image --scan               offline image audit
  OCapAudit --path /usr/bin --caps-only            capabilities only
  OCapAudit --path /usr --setuid-only              setuid/setgid only
  OCapAudit --scan --min-severity high             hide low/info
  OCapAudit --scan --fail-on high                  CI gate (exit 2)
  OCapAudit --scan --format sarif -o findings.sarif
  OCapAudit --scan --format json -o report.json
  OCapAudit --list-rules                           show ruleset
  OCapAudit --demo                                 self-test (exit 3 on miss)
  OCapAudit --decode 0x02000001...                 decode an xattr blob
  OCapAudit --getcap-file caps.txt --root /mnt     parse a getcap dump
  OCapAudit --scan -o report.html --accept accepted.json
  OCapAudit --compare old.json new.json            what is new, what was resolved
  OCapAudit --mounts                               nosuid check only
  OCapAudit --processes                            live ambient/inh audit
"""


def _write_out(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0


def _apply_no_color(flag: bool) -> None:
    if flag:
        set_no_color(True)
        os.environ["NO_COLOR"] = "1"


def _resolve_scan_paths(args: argparse.Namespace) -> List[str]:
    paths: List[str] = []
    if getattr(args, "path", None):
        for p in args.path:
            paths.append(p)
    if getattr(args, "root", None):
        root = os.path.abspath(os.path.expanduser(args.root))
        # If --path also given, treat them as relative to root when not absolute.
        if paths:
            resolved = []
            for p in paths:
                if os.path.isabs(p):
                    resolved.append(p)
                else:
                    resolved.append(os.path.join(root, p.lstrip("/")))
            paths = resolved
        else:
            # Default subtrees under the image root
            for sub in ("usr", "bin", "sbin", "opt", "lib", "lib64", "usr/local"):
                cand = os.path.join(root, sub)
                if os.path.isdir(cand):
                    paths.append(cand)
            if not paths:
                paths = [root]
    if not paths:
        raw = CONFIG.get("scan_paths", "/usr,/bin,/sbin,/opt")
        paths = [p.strip() for p in raw.split(",") if p.strip()]
    return [os.path.abspath(os.path.expanduser(p)) for p in paths]


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OCapAudit",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=("OCapAudit — offline/live Linux file-capabilities & "
                     "setuid/setgid auditor (OWL security distro)"),
    )
    parser.add_argument("--root", metavar="DIR",
                        help="offline image / chroot / mounted disk root")
    parser.add_argument("--path", metavar="DIR", action="append",
                        help="path to scan (repeatable); relative to --root when set")
    parser.add_argument("--scan", action="store_true",
                        help="run a full audit (capabilities + setuid + mounts)")
    parser.add_argument("--caps-only", action="store_true",
                        help="only evaluate file-capability rules")
    parser.add_argument("--setuid-only", action="store_true",
                        help="only evaluate setuid/setgid rules")
    parser.add_argument("--mounts", action="store_true",
                        help="only check fstab/mountinfo for missing nosuid")
    parser.add_argument("--processes", action="store_true",
                        help="only audit live process CapAmb/CapInh/CapPrm")
    parser.add_argument("--min-severity", metavar="SEV",
                        choices=SEVERITIES,
                        help="hide findings below this severity")
    parser.add_argument("--fail-on", metavar="SEV", choices=SEVERITIES,
                        help="exit 2 if any finding is at or above SEV")
    parser.add_argument("--format", choices=list(_EXPORTERS),
                        help="report format for -o / stdout")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    parser.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    parser.add_argument("--json", action="store_true",
                        help="shorthand for --format json")
    parser.add_argument("--list-rules", action="store_true",
                        help="print the ruleset and exit")
    parser.add_argument("--demo", action="store_true",
                        help="build a temp tree, audit, verify detections")
    parser.add_argument("--keep-demo", action="store_true",
                        help="with --demo, do not delete the temp tree")
    parser.add_argument("--decode", metavar="HEX",
                        help="decode a security.capability hex blob and exit")
    parser.add_argument("--encode", metavar="CAPS",
                        help="encode CAPS (comma-separated) to a hex blob and exit")
    parser.add_argument("--getcap-file", metavar="FILE",
                        help="parse a getcap -r dump (offline)")
    parser.add_argument("--xattr-dump", metavar="FILE",
                        help="parse a getfattr/OCapAudit xattr dump")
    parser.add_argument("--exclude", metavar="LIST",
                        help="comma-separated path prefixes to skip")
    parser.add_argument("--follow-symlinks", action="store_true",
                        help="follow symlinks while walking")
    parser.add_argument("--cross-filesystems", action="store_true",
                        help="do not stay on one filesystem (default: stay)")
    parser.add_argument("--max-files", type=int, help="hard cap on files visited")
    parser.add_argument("--max-depth", type=int, help="maximum directory depth")
    parser.add_argument("--no-getcap", action="store_true",
                        help="never shell out to getcap")
    parser.add_argument("--no-mounts", action="store_true",
                        help="skip fstab/mount checks during --scan")
    parser.add_argument("--with-processes", action="store_true",
                        help="include live process cap audit during --scan")
    parser.add_argument("--save-baseline", nargs="?", const="", metavar="FILE",
                        help="save a baseline snapshot after the scan")
    parser.add_argument("--diff", metavar="BASELINE",
                        help="diff against a baseline snapshot")
    parser.add_argument("--fail-on-regression", action="store_true",
                        help="exit 3 if --diff finds a medium+ regression")
    parser.add_argument("--quiet", "-q", action="store_true",
                        help="suppress non-finding chatter")
    parser.add_argument("--no-color", action="store_true",
                        help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OCapAudit {__version__}")
    args = parser.parse_args(argv)

    _apply_no_color(bool(args.no_color) or bool(os.environ.get("NO_COLOR")))

    # Config overlays
    if args.exclude is not None:
        CONFIG["exclude"] = args.exclude
    if args.follow_symlinks:
        CONFIG["follow_symlinks"] = True
    if args.cross_filesystems:
        CONFIG["one_filesystem"] = False
    if args.max_files is not None:
        CONFIG["max_files"] = max(1, args.max_files)
    if args.max_depth is not None:
        CONFIG["max_depth"] = max(1, args.max_depth)
    if args.no_getcap:
        CONFIG["use_getcap"] = False
    if args.min_severity:
        CONFIG["min_severity"] = args.min_severity

    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    fmt = "json" if args.json else (args.format or (by_name if by_name in _EXPORTERS else None))
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")

    if args.compare:
        try:
            diff = compare_reports(*(read_report(p) for p in args.compare))
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt or "txt", args.output, args.fail_on or "none", _write_out)
    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1

    # ── trivial one-shots ──
    if args.list_rules:
        if fmt == "json":
            return _write_out(json.dumps([r.to_dict() for r in RULES], indent=2), args.output)
        render_rules()
        return 0

    if args.decode:
        hx = args.decode.strip().lower().replace("0x", "").replace(" ", "")
        try:
            blob = bytes.fromhex(hx)
            d = decode_vfs_cap(blob)
        except (ValueError, CapDecodeError) as e:
            print(f"[ERROR] {e}", file=sys.stderr); return 1
        if fmt == "json":
            return _write_out(json.dumps(d, indent=2), args.output)
        print(json.dumps(d, indent=2) if args.quiet else "")
        if not args.quiet:
            for k, v in d.items():
                print(f"{k}: {v}")
        return 0

    if args.encode:
        try:
            blob = encode_vfs_cap(caps_to_mask(args.encode.split(",")), effective=True, version=2)
        except (ValueError, CapDecodeError) as e:
            print(f"[ERROR] {e}", file=sys.stderr); return 1
        text = "0x" + blob.hex()
        return _write_out(text + "\n", args.output)

    if args.demo:
        if not args.output:
            return run_demo(keep=bool(args.keep_demo))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_demo(keep=bool(args.keep_demo))
        return _write_out(_strip_ansi(buf.getvalue()), args.output) or rc

    # ── mounts / processes only ──
    if args.mounts and not args.scan and not args.caps_only and not args.setuid_only:
        root = args.root or "/"
        findings = collect_mount_findings(root=root)
        rep = {"tool": "OCapAudit", "version": __version__, "timestamp": stamp(utc=True),
               "paths": [root], "findings": sort_findings(findings),
               "capabilities": {}, "setuid": [], "stats": {"files": 0}}
        rep["summary"] = summarise(rep)
        return _cli_emit_report(rep, fmt, args, min_sev)

    if args.processes and not args.scan:
        findings = collect_process_findings()
        rep = {"tool": "OCapAudit", "version": __version__, "timestamp": stamp(utc=True),
               "paths": ["/proc"], "findings": sort_findings(findings),
               "capabilities": {}, "setuid": [], "stats": {"files": 0}}
        rep["summary"] = summarise(rep)
        return _cli_emit_report(rep, fmt, args, min_sev)

    # ── main scan path ──
    want_scan = args.scan or args.caps_only or args.setuid_only or args.path or args.root \
        or args.getcap_file or args.xattr_dump
    if not want_scan:
        parser.print_help()
        return 0

    # a dump alone is judged by itself, this machine is not scanned for it
    dump_only = bool(args.getcap_file or args.xattr_dump) and not (args.path or args.root or args.scan)
    paths = [] if dump_only else _resolve_scan_paths(args)
    missing = [p for p in args.path or [] if not any(os.path.exists(q) for q in paths if q.endswith(p.rstrip("/")))]
    if missing or (args.root and not os.path.isdir(os.path.expanduser(args.root))):
        print(f"[ERROR] not found: {', '.join(missing) or args.root}", file=sys.stderr)
        return 1
    preloaded: Dict[str, Dict[str, Any]] = {}
    if args.getcap_file:
        try:
            text = Path(args.getcap_file).expanduser().read_text(encoding="utf-8",
                                                                 errors="replace")
            preloaded.update(parse_getcap_output(text, root=args.root or ""))
        except OSError as e:
            print(f"[ERROR] {e}", file=sys.stderr); return 1
    if args.xattr_dump:
        try:
            text = Path(args.xattr_dump).expanduser().read_text(encoding="utf-8",
                                                                errors="replace")
            preloaded.update(parse_xattr_dump(text, root=args.root or ""))
        except OSError as e:
            print(f"[ERROR] {e}", file=sys.stderr); return 1

    dumps = [p for p in (args.getcap_file, args.xattr_dump) if p]
    if dumps and not preloaded:
        print(f"[ERROR] not graded: {', '.join(dumps)} (no file capability in it)", file=sys.stderr)
        return 1
    if not args.quiet and not fmt and not args.output:
        info(f"OCapAudit {__version__} — scanning {', '.join(paths or dumps)}")

    rep = scan_paths(
        paths,
        caps_only=bool(args.caps_only),
        setuid_only=bool(args.setuid_only),
        follow_symlinks=bool(CONFIG.get("follow_symlinks")),
        one_filesystem=bool(CONFIG.get("one_filesystem", True)),
        max_files=int(CONFIG.get("max_files", 2_000_000)),
        max_depth=int(CONFIG.get("max_depth", 64)),
        excludes=_parse_exclude(CONFIG.get("exclude", "")),
        use_getcap=bool(CONFIG.get("use_getcap", True)),
        progress=(not args.quiet) and sys.stderr.isatty() and not ui._NO_COLOR,
        preloaded_caps=preloaded,
    )
    root_for_mounts = args.root or ("/" if not args.root else args.root)
    rep = enrich_report(
        rep,
        check_mounts=not dump_only and not args.no_mounts and not args.caps_only and not args.setuid_only,
        check_processes=bool(args.with_processes) and not args.root,
        root=root_for_mounts if args.root else "/",
    )

    if dump_only:
        rep["paths"] = dumps
    if accepted:
        rep = apply_accepted(rep, accepted)

    if args.save_baseline is not None:
        p = save_baseline(rep, args.save_baseline or None)
        if p and not args.quiet:
            print(f"[+] baseline saved: {p}", file=sys.stderr)

    if args.diff:
        base = load_baseline(args.diff)
        if not base:
            return 1
        d = diff_baseline(base, rep)
        if fmt == "json" or (fmt is None and args.output and str(args.output).endswith(".json")):
            _write_out(json.dumps(d, indent=2, default=str), args.output)
        else:
            render_diff(d)
            if args.output:
                _write_out(json.dumps(d, indent=2, default=str), args.output)
        if args.fail_on_regression and d["regression"]:
            return 3
        return 0

    return _cli_emit_report(rep, fmt, args, min_sev)


def _cli_emit_report(rep: Dict[str, Any], fmt: Optional[str],
                     args: argparse.Namespace, min_sev: str) -> int:
    # Filter findings for display / fail-on
    filtered = filter_findings(rep.get("findings") or [], min_sev)
    view = dict(rep)
    view["findings"] = filtered
    view["summary"] = summarise(rep)        # hiding findings does not improve the grade
    view["min_severity"] = min_sev

    rc = 0
    if fmt or args.output:
        use_fmt = fmt or "txt"
        try:
            text = export_report(view, use_fmt, None)
        except ValueError as e:
            print(f"[ERROR] {e}", file=sys.stderr); return 1
        rc = _write_out(text, args.output)
    else:
        render_report(view, min_severity=min_sev, verbose=not args.quiet)

    if args.fail_on and fail_on_hit(rep["findings"], args.fail_on):
        print(f"[FAIL] findings at or above '{args.fail_on}' "
              f"(worst={worst_severity(rep['findings'])})", file=sys.stderr)
        return 2
    return rc
