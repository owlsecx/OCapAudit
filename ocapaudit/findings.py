from __future__ import annotations

from typing import Any, Dict, List, Optional

from .severity_model import _SEV_SCORE
from .ui import stamp

_FINDING_COUNTER = 0


def _next_fid() -> str:
    global _FINDING_COUNTER
    _FINDING_COUNTER += 1
    return f"OCA-{_FINDING_COUNTER:04d}"


def finding(rule_id: str, severity: str, title: str, path: str = "",
            evidence: str = "", remediation: str = "",
            cwe: str = "", mitre: str = "T1548", tags: Optional[List[str]] = None,
            extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    f: Dict[str, Any] = {
        "id":          _next_fid(),
        "rule_id":     rule_id,
        "severity":    (severity or "info").lower(),
        "title":       title,
        "path":        path,
        "evidence":    evidence,
        "remediation": remediation,
        "cwe":         cwe,
        "mitre":       mitre,
        "tags":        list(tags or []),
        "score":       _SEV_SCORE.get((severity or "info").lower(), 0.0),
        "timestamp":   stamp(utc=True),
    }
    if extra:
        f.update(extra)
    return f


def reset_findings() -> None:
    global _FINDING_COUNTER
    _FINDING_COUNTER = 0
