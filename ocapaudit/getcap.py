from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Any, Dict, List, Optional, Tuple

from .capabilities import CAP_BY_NAME, FULL_MASK, mask_to_caps
from .xattr import CapDecodeError, XATTR_NAME_CAPS, caps_text, decode_vfs_cap

_GETCAP_OLD = re.compile(r"^(?P<path>.+?)\s+=\s+(?P<caps>.+)$")


_GETCAP_NEW = re.compile(r"^(?P<path>\S.*?)\s+(?P<caps>(?:cap_[a-z_0-9]+|=|all)[\w,=+\-]*(?:\s+[\w,=+\-]+)*)$")


_CAP_CLAUSE = re.compile(r"^(?P<names>[a-z_0-9,]*)(?P<ops>(?:[=+\-][eip]*)+)$")


def parse_cap_text(text: str) -> Dict[str, Any]:
    """Parse a libcap text representation ("cap_net_raw+ep", "cap_a,cap_b=eip", "=ep").
    Returns permitted / inheritable masks and the effective flag."""
    eff_mask = perm = inh = 0
    for clause in text.strip().split():
        m = _CAP_CLAUSE.match(clause.lower())
        if not m:
            raise CapDecodeError(f"cannot parse capability clause '{clause}'")
        names = [n for n in m.group("names").split(",") if n]
        if not names or names == ["all"]:
            target = FULL_MASK
        else:
            target = 0
            for n in names:
                if n == "all":
                    target |= FULL_MASK
                elif n in CAP_BY_NAME:
                    target |= 1 << CAP_BY_NAME[n]
                elif re.fullmatch(r"cap_\d+", n) or n.isdigit():
                    target |= 1 << int(n.replace("cap_", ""))
                else:
                    raise CapDecodeError(f"unknown capability '{n}'")
        for op in re.findall(r"[=+\-][eip]*", m.group("ops")):
            sign, fl = op[0], op[1:]
            if sign == "=":
                eff_mask &= ~target; perm &= ~target; inh &= ~target
                sign = "+"
            for f in fl:
                if sign == "+":
                    if f == "e": eff_mask |= target
                    if f == "p": perm |= target
                    if f == "i": inh |= target
                else:
                    if f == "e": eff_mask &= ~target
                    if f == "p": perm &= ~target
                    if f == "i": inh &= ~target
    effective = eff_mask != 0
    return {"permitted": perm, "inheritable": inh, "effective": effective,
            "effective_mask": eff_mask}


def parse_getcap_output(text: str, root: str = "") -> Dict[str, Dict[str, Any]]:
    """Parse `getcap -r` output (both libcap <2.4x '=' syntax and modern syntax).
    Returns path → capability record. Paths are re-rooted when `root` given."""
    out: Dict[str, Dict[str, Any]] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "Failed to get capabilities" in line \
                or "Operation not supported" in line or "Permission denied" in line:
            continue
        m = _GETCAP_OLD.match(line)
        if not m:
            m = _GETCAP_NEW.match(line)
        if not m:
            continue
        path, caps = m.group("path").strip(), m.group("caps").strip()
        try:
            rec = parse_cap_text(caps)
        except CapDecodeError:
            continue
        if root and not path.startswith(root):
            path = os.path.join(root, path.lstrip("/"))
        out[path] = {
            "version": None, "source": "getcap",
            "effective": rec["effective"], "permitted": rec["permitted"],
            "inheritable": rec["inheritable"], "rootid": None,
            "permitted_caps": mask_to_caps(rec["permitted"]),
            "inheritable_caps": mask_to_caps(rec["inheritable"]),
            "text": caps_text(rec["permitted"], rec["inheritable"], rec["effective"]),
            "raw_hex": "", "unknown_bits": 0,
        }
    return out


def getcap_available() -> Optional[str]:
    for cand in ("getcap", "/sbin/getcap", "/usr/sbin/getcap"):
        p = shutil.which(cand) if "/" not in cand else (cand if os.access(cand, os.X_OK) else None)
        if p:
            return p
    return None


def run_getcap(paths: List[str], timeout: int = 600) -> Dict[str, Dict[str, Any]]:
    """Optional fallback: run `getcap -r` (read-only) when xattrs are unreadable."""
    exe = getcap_available()
    if not exe:
        return {}
    merged: Dict[str, Dict[str, Any]] = {}
    for p in paths:
        try:
            res = subprocess.run([exe, "-r", p], capture_output=True, text=True,
                                 timeout=timeout, errors="replace")
            merged.update(parse_getcap_output(res.stdout))
        except (OSError, subprocess.SubprocessError):
            continue
    return merged


def read_cap_xattr(path: str, follow: bool = False) -> Tuple[Optional[Dict[str, Any]], str]:
    """Return (decoded caps | None, status). status: ok|none|unsupported|denied|error|malformed."""
    if not hasattr(os, "getxattr"):
        return None, "unsupported"
    try:
        blob = os.getxattr(path, XATTR_NAME_CAPS, follow_symlinks=follow)
    except OSError as e:
        en = e.errno or 0
        if en in (61, 95):            # ENODATA / ENOTSUP
            return None, "none" if en == 61 else "unsupported"
        if en in (1, 13):             # EPERM / EACCES
            return None, "denied"
        return None, "error"
    try:
        d = decode_vfs_cap(blob)
        d["source"] = "xattr"
        return d, "ok"
    except CapDecodeError as e:
        return {"source": "xattr", "error": str(e), "raw_hex": bytes(blob).hex(),
                "version": None, "effective": False, "permitted": 0, "inheritable": 0,
                "rootid": None, "permitted_caps": [], "inheritable_caps": [],
                "text": "<malformed>", "unknown_bits": 0}, "malformed"


def parse_xattr_dump(text: str, root: str = "") -> Dict[str, Dict[str, Any]]:
    """Parse an offline dump of xattrs.

    Accepted line forms:
      <path><TAB>0x<hex>                      (OCapAudit dump format)
      # file: <path>  /  security.capability=0s<base64>   (getfattr -d -m - -e base64)
      # file: <path>  /  security.capability=0x<hex>      (getfattr -e hex)
    """
    import base64
    out: Dict[str, Dict[str, Any]] = {}
    cur: Optional[str] = None
    def _store(p: str, blob: bytes) -> None:
        if root and not p.startswith(root):
            p = os.path.join(root, p.lstrip("/"))
        try:
            d = decode_vfs_cap(blob)
            d["source"] = "dump"
        except CapDecodeError as e:
            d = {"source": "dump", "error": str(e), "raw_hex": blob.hex(), "version": None,
                 "effective": False, "permitted": 0, "inheritable": 0, "rootid": None,
                 "permitted_caps": [], "inheritable_caps": [], "text": "<malformed>",
                 "unknown_bits": 0}
        out[os.path.normpath(p)] = d
    for raw in text.splitlines():
        line = raw.rstrip("\n")
        if line.startswith("# file:"):
            cur = line[7:].strip()
            if not cur.startswith("/"):
                cur = "/" + cur
            continue
        if line.startswith("security.capability=") and cur:
            val = line.split("=", 1)[1].strip().strip('"')
            try:
                if val.startswith("0s"):
                    blob = base64.b64decode(val[2:])
                elif val.startswith("0x"):
                    blob = bytes.fromhex(val[2:])
                else:
                    continue
            except ValueError:
                continue
            _store(cur, blob)
            continue
        if "\t" in line:
            p, _, hx = line.partition("\t")
            hx = hx.strip()
            if hx.startswith("0x"):
                hx = hx[2:]
            try:
                _store(p.strip(), bytes.fromhex(hx))
            except ValueError:
                continue
    return out
