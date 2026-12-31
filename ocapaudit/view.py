from __future__ import annotations

from typing import Any, Callable, Dict, List

from .walker import summarise

# ═══════════════════════════════════════════════════════════════
# ONE FORM OF THE FINDINGS FOR THE PAGE, THE COMPARISON AND THE ACCEPTED LIST
# ═══════════════════════════════════════════════════════════════


def _plain(f: Dict[str, Any]) -> Dict[str, Any]:
    return {"rule": f["rule_id"], "severity": f["severity"], "title": f["title"], "file": f["path"], "line": 0,
            "target": "", "evidence": f["evidence"], "detail": "", "fix": f["remediation"],
            "refs": " / ".join(x for x in (f["cwe"], f["mitre"]) if x)}


def findings_of(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_plain(f) for f in rep["findings"]]


def with_findings(rep: Dict[str, Any], keep: Callable[[Dict[str, Any]], bool]) -> Dict[str, Any]:
    """The report with only the findings that `keep` wants, scored again."""
    rep = dict(rep, findings=[f for f in rep["findings"] if keep(_plain(f))])
    return dict(rep, summary=summarise(rep))


def head_of(rep: Dict[str, Any]) -> Dict[str, Any]:
    s = rep["summary"]
    return {"generated": rep["timestamp"], "root": rep["paths"][0] if len(rep["paths"]) == 1 else "",
            "score": s["score"], "grade": s["grade"],
            "targets": [[p, c["text"]] for p, c in rep["capabilities"].items()], "notes": []}
