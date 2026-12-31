from __future__ import annotations

from .accepted import accepted_text
from .html_report import report_to_html
import csv
import io
import json
from pathlib import Path
from typing import Any, Dict, Optional

from .identity import __author__, __version__, __website__
from .ansi import C, color
from .walker import filter_findings, summarise
from .capabilities import DANGEROUS_CAPS
from .ruleset import RULES
from .severity_model import SEVERITIES, _SEV_SARIF, sev_label
from .ui import hint, info, ok, print_header, section, stamp, table, wrap_print

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN,
                "C": C.YELLOW, "D": C.ORANGE, "F": C.RED + C.BOLD}


def render_summary(report: Dict[str, Any]) -> None:
    s = report.get("summary") or summarise(report)
    section("Summary")
    print(f"  Grade  {color(s['grade'], _GRADE_COLOR.get(s['grade'], C.WHITE))}   "
          f"Score {color(str(s['score']), C.CYAN)}/100   "
          f"Findings {color(str(s['total']), C.WHITE)}")
    rows = []
    for sev in SEVERITIES:
        n = s["by_severity"].get(sev, 0)
        if n:
            rows.append([sev_label(sev), str(n)])
    if rows:
        print()
        table(["Severity", "Count"], rows)
    st = report.get("stats") or {}
    print()
    info(f"Scanned {st.get('files', 0)} files in {st.get('elapsed_sec', 0)}s — "
         f"caps={st.get('caps_found', 0)} setuid={st.get('suid_found', 0)} "
         f"setgid={st.get('sgid_found', 0)} denied={st.get('denied', 0)}")


def render_findings(report: Dict[str, Any], min_severity: str = "info",
                    show_remediation: bool = True, limit: int = 0) -> None:
    findings = filter_findings(report.get("findings") or [], min_severity)
    section(f"Findings ({len(findings)})")
    if not findings:
        ok("No findings at or above severity '" + min_severity + "'.")
        return
    shown = findings if not limit else findings[:limit]
    for f in shown:
        print()
        print(f"  {sev_label(f['severity'])} {color(f['rule_id'], C.CYAN)}  "
              f"{color(f['title'], C.WHITE + C.BOLD)}")
        if f.get("path"):
            print(f"       {color('path', C.DIM)}  {f['path']}")
        if f.get("evidence"):
            wrap_print(f["evidence"], indent=7, clr=C.DIM)
        meta = []
        if f.get("cwe"):
            meta.append(f["cwe"])
        if f.get("mitre"):
            meta.append(f["mitre"])
        if f.get("tags"):
            meta.append(",".join(f["tags"]))
        if meta:
            print(f"       {color('refs', C.DIM)}  " + color(" · ".join(meta), C.BLUE))
        if show_remediation and f.get("remediation"):
            print(f"       {color('fix', C.DIM)}  "
                  + color(f["remediation"], C.GREEN))
    if limit and len(findings) > limit:
        hint(f"{len(findings) - limit} more finding(s) hidden — raise --limit or export.")


def render_capabilities(report: Dict[str, Any], limit: int = 50) -> None:
    caps = report.get("capabilities") or {}
    section(f"File capabilities ({len(caps)})")
    if not caps:
        info("None discovered.")
        return
    rows = []
    for i, (p, rec) in enumerate(caps.items()):
        if i >= limit:
            break
        rows.append([p, rec.get("text") or "?",
                     f"v{rec.get('version') or '?'}", rec.get("source") or "?"])
    table(["Path", "Capabilities", "Ver", "Src"], rows, max_col=40)
    if len(caps) > limit:
        hint(f"{len(caps) - limit} more — export JSON for the full list.")


def render_setuid(report: Dict[str, Any], limit: int = 50) -> None:
    items = report.get("setuid") or []
    section(f"SetUID / SetGID ({len(items)})")
    if not items:
        info("None discovered.")
        return
    rows = []
    for i, it in enumerate(items):
        if i >= limit:
            break
        bits = []
        if it.get("is_setuid"):
            bits.append("u+s")
        if it.get("is_setgid"):
            bits.append("g+s")
        rows.append([it.get("path", "?"), it.get("mode_oct", "?"),
                     "+".join(bits), f"{it.get('uid')}:{it.get('gid')}",
                     it.get("kind", "?")])
    table(["Path", "Mode", "Bits", "Owner", "Kind"], rows, max_col=40)
    if len(items) > limit:
        hint(f"{len(items) - limit} more — export JSON for the full list.")


def render_rules() -> None:
    print_header("OCapAudit Ruleset")
    rows = []
    for r in RULES:
        rows.append([r.id, r.severity, r.category, r.cwe, r.mitre, r.name[:42]])
    table(["ID", "Sev", "Cat", "CWE", "MITRE", "Name"], rows, max_col=42)
    print()
    info(f"{len(RULES)} rules · dangerous caps: {', '.join(sorted(DANGEROUS_CAPS))}")


def render_report(report: Dict[str, Any], *, min_severity: str = "info",
                  verbose: bool = True) -> None:
    print_header("OCapAudit Report")
    info(f"Paths : {', '.join(report.get('paths') or [])}")
    info(f"When  : {report.get('timestamp', stamp())}")
    render_summary(report)
    render_findings(report, min_severity=min_severity, show_remediation=True)
    if verbose:
        render_capabilities(report)
        render_setuid(report)
    print()
    print(accepted_text(report), end="")


def report_to_txt(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    s = report.get("summary") or summarise(report)
    buf.write("=" * 70 + "\n")
    buf.write(f"OCapAudit {__version__} — Linux Capabilities & SetUID Auditor\n")
    buf.write(f"Author: {__author__}  |  {__website__}\n")
    buf.write(f"Generated: {report.get('timestamp', stamp())}\n")
    buf.write("=" * 70 + "\n\n")
    buf.write(f"Paths : {', '.join(report.get('paths') or [])}\n")
    buf.write(f"Grade : {s['grade']}   Score: {s['score']}/100   "
              f"Findings: {s['total']}\n")
    buf.write("Severity counts: " +
              ", ".join(f"{k}={v}" for k, v in s["by_severity"].items() if v) + "\n")
    st = report.get("stats") or {}
    buf.write(f"Stats : files={st.get('files', 0)} caps={st.get('caps_found', 0)} "
              f"suid={st.get('suid_found', 0)} elapsed={st.get('elapsed_sec', 0)}s\n\n")
    buf.write("-" * 70 + "\nFINDINGS\n" + "-" * 70 + "\n")
    for f in report.get("findings") or []:
        buf.write(f"\n[{f.get('severity','').upper()}] {f.get('rule_id')} — {f.get('title')}\n")
        if f.get("path"):
            buf.write(f"  path     : {f['path']}\n")
        if f.get("evidence"):
            buf.write(f"  evidence : {f['evidence']}\n")
        if f.get("cwe") or f.get("mitre"):
            buf.write(f"  refs     : {f.get('cwe','')} {f.get('mitre','')}\n")
        if f.get("remediation"):
            buf.write(f"  remediate: {f['remediation']}\n")
    caps = report.get("capabilities") or {}
    if caps:
        buf.write("\n" + "-" * 70 + "\nFILE CAPABILITIES\n" + "-" * 70 + "\n")
        for p, rec in caps.items():
            buf.write(f"  {p}\n    {rec.get('text','?')}  (v{rec.get('version')} via {rec.get('source')})\n")
    suid = report.get("setuid") or []
    if suid:
        buf.write("\n" + "-" * 70 + "\nSETUID / SETGID\n" + "-" * 70 + "\n")
        for it in suid:
            bits = ("u+s" if it.get("is_setuid") else "") + ("g+s" if it.get("is_setgid") else "")
            buf.write(f"  {it.get('path')}  mode={it.get('mode_oct')} {bits} "
                      f"{it.get('uid')}:{it.get('gid')}\n")
    buf.write("\n" + "=" * 70 + "\n")
    buf.write("Remediation commands above are ADVISORY ONLY — OCapAudit never applies them.\n")
    return buf.getvalue() + accepted_text(report)


def report_to_md(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    s = report.get("summary") or summarise(report)
    buf.write(f"# OCapAudit Report\n\n")
    buf.write(f"**Version** {__version__} · **Author** {__author__} · "
              f"**Site** [{__website__}](https://{__website__})\n\n")
    buf.write(f"- Generated: `{report.get('timestamp', stamp())}`\n")
    buf.write(f"- Paths: {', '.join('`'+p+'`' for p in (report.get('paths') or []))}\n")
    buf.write(f"- Grade: **{s['grade']}** · Score **{s['score']}/100** · "
              f"Findings **{s['total']}**\n\n")
    buf.write("## Severity summary\n\n| Severity | Count |\n|---|---:|\n")
    for sev in SEVERITIES:
        n = s["by_severity"].get(sev, 0)
        if n:
            buf.write(f"| {sev} | {n} |\n")
    buf.write("\n## Findings\n\n")
    if not report.get("findings"):
        buf.write("_No findings._\n")
    for f in report.get("findings") or []:
        buf.write(f"### [{f.get('severity','').upper()}] {f.get('rule_id')} — {f.get('title')}\n\n")
        if f.get("path"):
            buf.write(f"- **Path**: `{f['path']}`\n")
        if f.get("evidence"):
            buf.write(f"- **Evidence**: {f['evidence']}\n")
        refs = " · ".join(x for x in (f.get("cwe"), f.get("mitre")) if x)
        if refs:
            buf.write(f"- **Refs**: {refs}\n")
        if f.get("remediation"):
            buf.write(f"- **Remediation** (advisory):\n\n```bash\n{f['remediation']}\n```\n")
        buf.write("\n")
    caps = report.get("capabilities") or {}
    if caps:
        buf.write("## File capabilities\n\n| Path | Caps | Ver | Src |\n|---|---|---|---|\n")
        for p, rec in caps.items():
            buf.write(f"| `{p}` | `{rec.get('text','')}` | {rec.get('version')} | {rec.get('source')} |\n")
        buf.write("\n")
    suid = report.get("setuid") or []
    if suid:
        buf.write("## SetUID / SetGID\n\n| Path | Mode | Bits | Owner |\n|---|---|---|---|\n")
        for it in suid:
            bits = ("u+s" if it.get("is_setuid") else "") + ("g+s" if it.get("is_setgid") else "")
            buf.write(f"| `{it.get('path')}` | {it.get('mode_oct')} | {bits} | "
                      f"{it.get('uid')}:{it.get('gid')} |\n")
        buf.write("\n")
    buf.write("---\n_OCapAudit is read-only; remediation commands are never applied._\n")
    return buf.getvalue() + accepted_text(report, "md")


def _jsonable(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_jsonable(v) for v in obj]
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    return str(obj)


def report_to_json(report: Dict[str, Any]) -> str:
    return json.dumps(_jsonable(report), indent=2, sort_keys=False)


def report_to_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "rule_id", "severity", "title", "path", "evidence",
                "cwe", "mitre", "remediation", "tags", "score"])
    for f in report.get("findings") or []:
        w.writerow([
            f.get("id"), f.get("rule_id"), f.get("severity"), f.get("title"),
            f.get("path"), f.get("evidence"), f.get("cwe"), f.get("mitre"),
            f.get("remediation"), ",".join(f.get("tags") or []), f.get("score"),
        ])
    return buf.getvalue()


def report_to_sarif(report: Dict[str, Any]) -> str:
    """Emit SARIF 2.1.0 for CI / code-scanning ingestion."""
    rules_sarif = []
    for r in RULES:
        rules_sarif.append({
            "id": r.id,
            "name": r.name,
            "shortDescription": {"text": r.name},
            "fullDescription": {"text": r.description},
            "help": {"text": r.remediation, "markdown": f"`{r.remediation}`"},
            "properties": {
                "security-severity": r.severity,
                "cwe": r.cwe,
                "mitre": r.mitre,
                "tags": ["security", "linux", "capabilities"] + r.tags,
            },
            "defaultConfiguration": {
                "level": _SEV_SARIF.get(r.severity, "note"),
            },
        })
    results = []
    for f in report.get("findings") or []:
        res: Dict[str, Any] = {
            "ruleId": f.get("rule_id"),
            "level": _SEV_SARIF.get(f.get("severity", "info"), "note"),
            "message": {"text": f"{f.get('title')}: {f.get('evidence')}"},
            "properties": {
                "cwe": f.get("cwe"),
                "mitre": f.get("mitre"),
                "remediation": f.get("remediation"),
                "severity": f.get("severity"),
                "score": f.get("score"),
            },
        }
        if f.get("path"):
            res["locations"] = [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f["path"], "uriBaseId": "%SRCROOT%"},
                }
            }]
        results.append(res)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "OCapAudit",
                    "version": __version__,
                    "informationUri": f"https://{__website__}",
                    "rules": rules_sarif,
                }
            },
            "results": results,
            "invocations": [{
                "executionSuccessful": True,
                "endTimeUtc": report.get("timestamp") or stamp(utc=True).replace(" ", "T") + "Z",
            }],
            "properties": {
                "summary": report.get("summary") or summarise(report),
                "paths": report.get("paths"),
            },
        }],
    }
    return json.dumps(doc, indent=2)


_EXPORTERS = {
    "txt":   ("txt",  report_to_txt),
    "md":    ("md",   report_to_md),
    "markdown": ("md", report_to_md),
    "json":  ("json", report_to_json),
    "csv":   ("csv",  report_to_csv),
    "sarif": ("sarif.json", report_to_sarif),
    "html":  ("html", report_to_html),
}


def export_report(report: Dict[str, Any], fmt: str, path: Optional[str] = None) -> str:
    key = (fmt or "txt").lower()
    if key not in _EXPORTERS:
        raise ValueError(f"unknown format '{fmt}' (choose: {', '.join(_EXPORTERS)})")
    _ext, fn = _EXPORTERS[key]
    text = fn(report)
    if path:
        p = Path(path).expanduser()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return text
