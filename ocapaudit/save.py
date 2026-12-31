from __future__ import annotations

from .html_report import report_to_html
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

from .identity import __version__
from .ansi import C, color
from .configuration import CONFIG, _APP_DIR, _BASELINE_DIR
from .walker import sort_findings, summarise
from .rendering import report_to_csv, report_to_json, report_to_md, report_to_sarif, report_to_txt
from .severity_model import sev_at_least, sev_label, sev_rank
from .ui import err, info, ok, print_header, section, warn

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False


def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)


def offer_export(report: Dict[str, Any], label: str = "") -> None:
    """Format picker → save chooser."""
    if not report:
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    print(f"  {color('[1]', C.GREEN)}  TXT")
    print(f"  {color('[2]', C.GREEN)}  Markdown")
    print(f"  {color('[3]', C.GREEN)}  JSON")
    print(f"  {color('[4]', C.GREEN)}  CSV")
    print(f"  {color('[5]', C.GREEN)}  SARIF 2.1.0")
    print(f"  {color('[6]', C.GREEN)}  HTML")
    fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"ocapaudit-{label or 'report'}-{ts}"
    mapping = {"1": ("txt", report_to_txt), "2": ("md", report_to_md),
               "3": ("json", report_to_json), "4": ("csv", report_to_csv),
               "5": ("sarif.json", report_to_sarif), "6": ("html", report_to_html)}
    ext, fn = mapping.get(fmt, mapping["1"])
    offer_save(fn(report), base + "." + ext if not ext.startswith(".") else base + "." + ext.split(".", 1)[-1]
               if False else (base + "." + ext), ask_first=False)


def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")


def save_baseline(report: Dict[str, Any], path: Optional[str] = None) -> Optional[Path]:
    try:
        _BASELINE_DIR.mkdir(parents=True, exist_ok=True)
        if path:
            p = Path(path).expanduser()
        else:
            ts = datetime.now().strftime("%Y%m%d-%H%M%S")
            p = _BASELINE_DIR / f"baseline-{ts}.json"
        slim = {
            "tool": "OCapAudit", "version": __version__,
            "timestamp": report.get("timestamp"),
            "paths": report.get("paths"),
            "summary": report.get("summary") or summarise(report),
            "findings": [
                {"rule_id": f.get("rule_id"), "severity": f.get("severity"),
                 "path": f.get("path"), "title": f.get("title")}
                for f in (report.get("findings") or [])
            ],
            "capabilities": {
                pth: rec.get("text") for pth, rec in (report.get("capabilities") or {}).items()
            },
            "setuid": [
                {"path": it.get("path"), "mode": it.get("mode_oct"),
                 "setuid": it.get("is_setuid"), "setgid": it.get("is_setgid")}
                for it in (report.get("setuid") or [])
            ],
        }
        p.write_text(json.dumps(slim, indent=2), encoding="utf-8")
        return p
    except OSError as e:
        err(f"Cannot save baseline: {e}")
        return None


def load_baseline(path: str) -> Optional[Dict[str, Any]]:
    try:
        with open(Path(path).expanduser(), "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        err(f"Cannot load baseline: {e}")
        return None


def diff_baseline(base: Dict[str, Any], report: Dict[str, Any]) -> Dict[str, Any]:
    def key(f: Dict[str, Any]) -> str:
        return f"{f.get('rule_id')}|{f.get('path')}"
    base_map = {key(f): f for f in (base.get("findings") or [])}
    cur_map = {key(f): f for f in (report.get("findings") or [])}
    added = [cur_map[k] for k in cur_map.keys() - base_map.keys()]
    removed = [base_map[k] for k in base_map.keys() - cur_map.keys()]
    changed = []
    for k in base_map.keys() & cur_map.keys():
        if base_map[k].get("severity") != cur_map[k].get("severity"):
            changed.append({"before": base_map[k], "after": cur_map[k]})
    regression = any(sev_at_least(f.get("severity", "info"), "medium") for f in added) or \
        any(sev_rank(c["after"].get("severity", "info")) >
            sev_rank(c["before"].get("severity", "info")) for c in changed)
    return {
        "added": sort_findings(added),
        "removed": removed,
        "changed": changed,
        "regression": regression,
        "base_timestamp": base.get("timestamp"),
        "report_timestamp": report.get("timestamp"),
    }


def render_diff(d: Dict[str, Any]) -> None:
    print_header("Baseline Diff")
    info(f"Base : {d.get('base_timestamp')}")
    info(f"Now  : {d.get('report_timestamp')}")
    if d.get("regression"):
        err("REGRESSION detected (new / worsened ≥ medium findings).")
    else:
        ok("No medium+ regression.")
    section(f"Added ({len(d.get('added') or [])})")
    for f in d.get("added") or []:
        print(f"  {sev_label(f.get('severity','info'))} {f.get('rule_id')}  {f.get('path')}")
    section(f"Removed ({len(d.get('removed') or [])})")
    for f in d.get("removed") or []:
        print(f"  {sev_label(f.get('severity','info'))} {f.get('rule_id')}  {f.get('path')}")
    section(f"Changed severity ({len(d.get('changed') or [])})")
    for c in d.get("changed") or []:
        print(f"  {c['before'].get('rule_id')}  {c['before'].get('path')}  "
              f"{c['before'].get('severity')} → {c['after'].get('severity')}")
