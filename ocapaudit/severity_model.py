from __future__ import annotations

from typing import Dict, List

from .ansi import C, color

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]


_SEV_RANK: Dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


_SEV_COLOR: Dict[str, str] = {
    "critical": C.BG_RED + C.WHITE + C.BOLD,
    "high":     C.RED + C.BOLD,
    "medium":   C.ORANGE,
    "low":      C.YELLOW,
    "info":     C.BLUE,
}


_SEV_SARIF: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note",
}


_SEV_SCORE: Dict[str, float] = {
    "critical": 9.5, "high": 7.8, "medium": 5.5, "low": 3.1, "info": 0.0,
}


def sev_rank(sev: str) -> int:
    return _SEV_RANK.get((sev or "info").lower(), 0)


def sev_label(sev: str) -> str:
    s = (sev or "info").lower()
    return color(f" {s.upper():<8} ", _SEV_COLOR.get(s, C.WHITE))


def sev_at_least(sev: str, floor: str) -> bool:
    return sev_rank(sev) >= sev_rank(floor)


def bump(sev: str, steps: int = 1) -> str:
    r = min(4, max(0, sev_rank(sev) + steps))
    for k, v in _SEV_RANK.items():
        if v == r:
            return k
    return sev
