from __future__ import annotations

import struct
from typing import Any, Dict, List, Optional

from .capabilities import CAP_LAST, FULL_MASK, cap_name, mask_to_caps

VFS_CAP_REVISION_MASK = 0xFF000000


VFS_CAP_FLAGS_MASK    = 0x00FFFFFF


VFS_CAP_FLAGS_EFFECTIVE = 0x000001


VFS_CAP_REVISION_1 = 0x01000000


VFS_CAP_REVISION_2 = 0x02000000


VFS_CAP_REVISION_3 = 0x03000000


XATTR_CAPS_SZ_1 = 12


XATTR_CAPS_SZ_2 = 20


XATTR_CAPS_SZ_3 = 24


XATTR_NAME_CAPS = "security.capability"


class CapDecodeError(ValueError):
    pass


def decode_vfs_cap(blob: bytes) -> Dict[str, Any]:
    """Decode a raw security.capability xattr value into a dict."""
    if not isinstance(blob, (bytes, bytearray)):
        raise CapDecodeError("blob is not bytes")
    if len(blob) < 4:
        raise CapDecodeError(f"blob too short ({len(blob)} bytes)")
    magic_etc = struct.unpack_from("<I", blob, 0)[0]
    rev = magic_etc & VFS_CAP_REVISION_MASK
    flags = magic_etc & VFS_CAP_FLAGS_MASK
    rootid: Optional[int] = None
    if rev == VFS_CAP_REVISION_1:
        if len(blob) != XATTR_CAPS_SZ_1:
            raise CapDecodeError(f"v1 blob must be {XATTR_CAPS_SZ_1} bytes, got {len(blob)}")
        perm, inh = struct.unpack_from("<II", blob, 4)
        version = 1
    elif rev == VFS_CAP_REVISION_2:
        if len(blob) != XATTR_CAPS_SZ_2:
            raise CapDecodeError(f"v2 blob must be {XATTR_CAPS_SZ_2} bytes, got {len(blob)}")
        p0, i0, p1, i1 = struct.unpack_from("<IIII", blob, 4)
        perm = p0 | (p1 << 32)
        inh = i0 | (i1 << 32)
        version = 2
    elif rev == VFS_CAP_REVISION_3:
        if len(blob) != XATTR_CAPS_SZ_3:
            raise CapDecodeError(f"v3 blob must be {XATTR_CAPS_SZ_3} bytes, got {len(blob)}")
        p0, i0, p1, i1, rootid = struct.unpack_from("<IIIII", blob, 4)
        perm = p0 | (p1 << 32)
        inh = i0 | (i1 << 32)
        version = 3
    else:
        raise CapDecodeError(f"unknown capability revision 0x{rev:08x}")
    effective = bool(flags & VFS_CAP_FLAGS_EFFECTIVE)
    unknown_bits = (perm | inh) & ~FULL_MASK
    return {
        "version":     version,
        "magic":       f"0x{magic_etc:08x}",
        "effective":   effective,
        "permitted":   perm,
        "inheritable": inh,
        "rootid":      rootid,
        "permitted_caps":   mask_to_caps(perm),
        "inheritable_caps": mask_to_caps(inh),
        "unknown_bits": unknown_bits,
        "text":        caps_text(perm, inh, effective),
        "raw_hex":     bytes(blob).hex(),
    }


def encode_vfs_cap(permitted: int, inheritable: int = 0, effective: bool = True,
                   version: int = 2, rootid: int = 0) -> bytes:
    """Build a valid security.capability blob (used by --demo and tests)."""
    flags = VFS_CAP_FLAGS_EFFECTIVE if effective else 0
    if version == 1:
        return struct.pack("<III", VFS_CAP_REVISION_1 | flags,
                           permitted & 0xFFFFFFFF, inheritable & 0xFFFFFFFF)
    p0, p1 = permitted & 0xFFFFFFFF, (permitted >> 32) & 0xFFFFFFFF
    i0, i1 = inheritable & 0xFFFFFFFF, (inheritable >> 32) & 0xFFFFFFFF
    if version == 3:
        return struct.pack("<IIIIII", VFS_CAP_REVISION_3 | flags, p0, i0, p1, i1, rootid)
    return struct.pack("<IIIII", VFS_CAP_REVISION_2 | flags, p0, i0, p1, i1)


def caps_text(perm: int, inh: int, effective: bool) -> str:
    """Render capabilities in the modern libcap textual form (cap_x,cap_y=eip)."""
    if perm == 0 and inh == 0:
        return ""
    groups: Dict[str, List[str]] = {}
    for bit in range(64):
        b = 1 << bit
        p, i = bool(perm & b), bool(inh & b)
        if not (p or i):
            continue
        flags = ""
        if effective and p:
            flags += "e"
        if i:
            flags += "i"
        if p:
            flags += "p"
        groups.setdefault(flags, []).append(cap_name(bit))
    parts = []
    for flags in sorted(groups, key=lambda f: (-len(groups[f]), f)):
        names = groups[flags]
        if flags in ("ep", "eip", "p", "ip") and len(names) == CAP_LAST + 1:
            parts.append("=" + flags)
        else:
            parts.append(",".join(names) + "=" + flags)
    return " ".join(parts)
