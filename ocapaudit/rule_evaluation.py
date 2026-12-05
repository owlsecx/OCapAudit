from __future__ import annotations

from typing import Any, Dict, List, Optional

from .classify import RISKY_BINARIES, SCRIPT_INTERPRETERS, basename_of, is_interpreter_binary, path_is_sensitive
from .findings import finding
from .capabilities import DANGEROUS_CAPS, ESCALATION_CAPS, FULL_MASK
from .ruleset import KNOWN_SUID, RULES_BY_ID
from .xattr import caps_text

def _emit(rule_id: str, path: str, evidence: str, severity: Optional[str] = None,
          extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    r = RULES_BY_ID[rule_id]
    return finding(
        rule_id=r.id,
        severity=severity or r.severity,
        title=r.name,
        path=path,
        evidence=evidence,
        remediation=r.remediation.replace("PATH", path or "<path>"),
        cwe=r.cwe,
        mitre=r.mitre,
        tags=r.tags,
        extra=extra,
    )


def evaluate_caps(path: str, meta: Dict[str, Any], caps: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Apply capability rules to one (path, metadata, decoded-caps) triple."""
    out: List[Dict[str, Any]] = []
    if not caps or caps.get("error"):
        if caps and caps.get("error"):
            out.append(_emit("CAP-MALFORMED", path,
                             f"malformed security.capability: {caps.get('error')} "
                             f"(raw={caps.get('raw_hex','')[:40]})"))
        return out

    perm_caps = set(caps.get("permitted_caps") or [])
    inh_caps = set(caps.get("inheritable_caps") or [])
    all_caps = perm_caps | inh_caps
    text = caps.get("text") or caps_text(caps.get("permitted", 0),
                                         caps.get("inheritable", 0),
                                         caps.get("effective", False))
    danger = all_caps & DANGEROUS_CAPS
    escal = all_caps & ESCALATION_CAPS

    # Full / near-full set
    if len(perm_caps) >= 32 or (caps.get("permitted", 0) & FULL_MASK) == FULL_MASK:
        out.append(_emit("CAP-FULLSET", path,
                         f"permitted has {len(perm_caps)} capabilities: {text}"))

    # Dangerous on writable
    if danger and (meta.get("world_writable") or meta.get("group_writable")):
        out.append(_emit("CAP-DANGER-WRITABLE", path,
                         f"{','.join(sorted(danger))} on mode {meta.get('mode_oct')} "
                         f"(w={'world' if meta.get('world_writable') else 'group'}): {text}"))

    # Dangerous on user-owned
    if danger and meta.get("user_owned") and not meta.get("owner_root"):
        out.append(_emit("CAP-DANGER-USEROWNED", path,
                         f"{','.join(sorted(danger))} owned by uid={meta.get('uid')}: {text}"))

    # Root-equivalent (if not already covered by writable/userowned)
    if escal and not any(f["rule_id"].startswith("CAP-DANGER") for f in out):
        # Soften pure cap_net_raw on ping etc.
        sev = None
        bn = basename_of(path)
        if escal <= {"cap_net_raw", "cap_net_bind_service", "cap_net_admin"} and bn in (
                "ping", "ping6", "traceroute", "traceroute6", "arping", "clockdiff"):
            sev = "low"
        out.append(_emit("CAP-SETUID-EQUIV", path,
                         f"dangerous caps {','.join(sorted(escal))}: {text}",
                         severity=sev))

    # Inheritable
    if inh_caps:
        out.append(_emit("CAP-INHERITABLE", path,
                         f"inheritable={','.join(sorted(inh_caps))}: {text}"))

    # Script
    if meta.get("kind") == "script" and all_caps:
        out.append(_emit("CAP-ON-SCRIPT", path,
                         f"script (#!{meta.get('shebang')}) has caps: {text}"))

    # Interpreter
    if is_interpreter_binary(path, meta) and escal:
        out.append(_emit("CAP-ON-INTERPRETER", path,
                         f"interpreter '{basename_of(path)}' has {','.join(sorted(escal))}: {text}"))

    # Sensitive path
    if all_caps and path_is_sensitive(path):
        out.append(_emit("CAP-SENSITIVE-PATH", path,
                         f"caps under sensitive tree: {text}"))

    # Known-risky package binary
    bn = basename_of(path)
    for name, spec in RISKY_BINARIES.items():
        if bn == name or bn.startswith(name + ".") or bn.startswith(name + "-"):
            hit = all_caps & set(spec["caps"])
            # For "ping"-class allow net_raw alone at low; others fire.
            if hit:
                # Skip if we already fired CAP-ON-INTERPRETER for the same path.
                if name in SCRIPT_INTERPRETERS and any(f["rule_id"] == "CAP-ON-INTERPRETER" for f in out):
                    continue
                sev = "medium"
                if hit & DANGEROUS_CAPS and name not in ("ping", "traceroute", "arping"):
                    sev = "high"
                if name == "nmap" and ("cap_net_raw" in hit or "cap_net_admin" in hit):
                    sev = "high"
                out.append(_emit("CAP-RISKY-BINARY", path,
                                 f"{name}: {spec['why']}; caps={','.join(sorted(hit))}",
                                 severity=sev))
            break

    # Namespaced (v3 with rootid)
    if caps.get("version") == 3 and caps.get("rootid") is not None:
        rid = caps["rootid"]
        sev = "info" if rid != 0 else "low"
        out.append(_emit("CAP-NAMESPACED", path,
                         f"v3 capability rootid={rid}; {text}",
                         severity=sev))

    return out


def evaluate_setuid(path: str, meta: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Apply setuid / setgid rules."""
    out: List[Dict[str, Any]] = []
    if not (meta.get("is_setuid") or meta.get("is_setgid")):
        return out
    bits = []
    if meta.get("is_setuid"):
        bits.append("setuid")
    if meta.get("is_setgid"):
        bits.append("setgid")
    bitstr = "+".join(bits)
    mode = meta.get("mode_oct", "????")
    owner = f"uid={meta.get('uid')} gid={meta.get('gid')}"

    if is_interpreter_binary(path, meta):
        out.append(_emit("SUID-INTERPRETER", path,
                         f"{bitstr} on interpreter '{basename_of(path)}' mode={mode} {owner}"))

    if meta.get("kind") == "script":
        out.append(_emit("SUID-SCRIPT", path,
                         f"{bitstr} on script (#!{meta.get('shebang')}) mode={mode} {owner}"))

    if meta.get("world_writable") or (meta.get("group_writable") and meta.get("is_setuid")):
        out.append(_emit("SUID-WORLD-WRITABLE", path,
                         f"{bitstr} writable mode={mode} {owner}"))

    if meta.get("user_owned") and not meta.get("owner_root"):
        # setuid-to-self is less interesting; setuid-to-root owned by user is critical.
        # Also flag setgid when group is privileged (0, shadow=42, disk, sudo, ...).
        out.append(_emit("SUID-USEROWNED", path,
                         f"{bitstr} owned by non-root uid={meta.get('uid')} mode={mode}"))

    if path_is_sensitive(path):
        out.append(_emit("SUID-SENSITIVE-PATH", path,
                         f"{bitstr} under sensitive path mode={mode} {owner}"))

    bn = basename_of(path)
    if bn in RISKY_BINARIES and bn not in ("ping", "ping6", "traceroute", "traceroute6"):
        if not any(f["rule_id"] == "SUID-INTERPRETER" for f in out):
            out.append(_emit("SUID-GTFOBINS", path,
                             f"{bitstr} on GTFOBins '{bn}': {RISKY_BINARIES[bn]['why']}"))

    # Unusual setuid root (informational softening)
    if meta.get("is_setuid") and meta.get("owner_root") and bn not in KNOWN_SUID \
            and not any(f["rule_id"] in ("SUID-INTERPRETER", "SUID-SCRIPT",
                                         "SUID-WORLD-WRITABLE", "SUID-USEROWNED",
                                         "SUID-SENSITIVE-PATH", "SUID-GTFOBINS") for f in out):
        out.append(_emit("SUID-UNUSUAL", path,
                         f"setuid-root binary '{bn}' not in the common package set; mode={mode}"))

    if meta.get("is_setgid") and meta.get("world_writable") \
            and not any(f["rule_id"] == "SUID-WORLD-WRITABLE" for f in out):
        out.append(_emit("SGID-WORLD-WRITABLE", path,
                         f"setgid world-writable mode={mode} {owner}"))

    return out
