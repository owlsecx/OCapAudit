from __future__ import annotations

import os
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Dict, Optional

from .classify import ELF_MAGIC, classify_file
from .walker import enrich_report, scan_paths
from .getcap import parse_cap_text, parse_getcap_output, parse_xattr_dump
from .capabilities import caps_to_mask, mask_to_caps
from .rendering import render_report
from .ui import err, hint, info, ok, print_header, section, warn
from .xattr import CapDecodeError, XATTR_NAME_CAPS, decode_vfs_cap, encode_vfs_cap

def _write_executable(path: str, body: bytes, mode: int = 0o755) -> None:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "wb") as f:
        f.write(body)
    os.chmod(path, mode)


def build_demo_tree(root: Optional[str] = None) -> Dict[str, str]:
    """Build a temporary tree with planted findings for --demo.

    Returns dict of logical name → absolute path.
    """
    root = root or tempfile.mkdtemp(prefix="ocapaudit-demo-")
    paths: Dict[str, str] = {"root": root}

    # 1. Fake setuid python interpreter (ELF magic + setuid bit). Critical.
    py = os.path.join(root, "usr", "bin", "python3")
    _write_executable(py, ELF_MAGIC + b"\x02\x01\x01" + b"\x00" * 50, 0o755)
    try:
        os.chmod(py, 0o4755)  # setuid
    except OSError:
        # Some filesystems (noexec/nosuid mounts, or non-owner) refuse setuid —
        # still plant the mode via a secondary chmod attempt; demo will detect whatever lands.
        try:
            st = os.lstat(py)
            os.chmod(py, st.st_mode | stat.S_ISUID)
        except OSError:
            pass
    paths["setuid_python"] = py

    # 2. Setuid script (shebang). High.
    script = os.path.join(root, "usr", "local", "bin", "bad-script.sh")
    _write_executable(script, b"#!/bin/bash\necho pwned\n", 0o755)
    try:
        os.chmod(script, 0o4755)
    except OSError:
        try:
            os.chmod(script, os.lstat(script).st_mode | stat.S_ISUID)
        except OSError:
            pass
    paths["setuid_script"] = script

    # 3. Binary with dangerous capability xattr (cap_setuid|cap_dac_override +ep).
    evil = os.path.join(root, "opt", "evilbin")
    _write_executable(evil, ELF_MAGIC + b"\x02\x01\x01" + b"\x00" * 50, 0o755)
    # Make it world-writable so CAP-DANGER-WRITABLE also fires.
    try:
        os.chmod(evil, 0o777)
    except OSError:
        pass
    blob = encode_vfs_cap(
        permitted=caps_to_mask(["cap_setuid", "cap_dac_override", "cap_sys_admin"]),
        inheritable=0, effective=True, version=2,
    )
    xattr_ok = False
    if hasattr(os, "setxattr"):
        try:
            os.setxattr(evil, XATTR_NAME_CAPS, blob)
            xattr_ok = True
        except OSError:
            xattr_ok = False
    paths["evil_cap_bin"] = evil
    paths["evil_cap_blob_hex"] = blob.hex()
    paths["evil_cap_xattr_ok"] = "1" if xattr_ok else "0"

    # When xattr cannot be written (permissions / FS), drop a dump file the
    # scanner can preload so the capability rules still exercise.
    dump = os.path.join(root, "caps.dump")
    with open(dump, "w", encoding="utf-8") as f:
        f.write(f"{evil}\t0x{blob.hex()}\n")
    paths["caps_dump"] = dump

    # 4. Clean ordinary binary — must NOT produce findings.
    clean = os.path.join(root, "usr", "bin", "trueish")
    _write_executable(clean, ELF_MAGIC + b"\x02\x01\x01" + b"\x00" * 50, 0o755)
    paths["clean"] = clean

    # 5. Caps under /tmp-like path inside the tree.
    tmpish = os.path.join(root, "tmp", "planted")
    _write_executable(tmpish, ELF_MAGIC + b"\x02\x01\x01" + b"\x00" * 30, 0o755)
    blob2 = encode_vfs_cap(permitted=caps_to_mask(["cap_net_raw", "cap_net_admin"]),
                           effective=True, version=2)
    if hasattr(os, "setxattr"):
        try:
            os.setxattr(tmpish, XATTR_NAME_CAPS, blob2)
        except OSError:
            pass
    with open(dump, "a", encoding="utf-8") as f:
        f.write(f"{tmpish}\t0x{blob2.hex()}\n")
    paths["tmp_cap"] = tmpish

    # 6. Mini fstab missing nosuid on /home.
    fstab = os.path.join(root, "etc", "fstab")
    os.makedirs(os.path.dirname(fstab), exist_ok=True)
    with open(fstab, "w", encoding="utf-8") as f:
        f.write("# demo fstab\n")
        f.write("UUID=demo /home ext4 defaults 0 2\n")
        f.write("tmpfs /tmp tmpfs defaults 0 0\n")
    paths["fstab"] = fstab

    # 7. nmap-like binary with cap_net_raw (risky package rule).
    nmap = os.path.join(root, "usr", "bin", "nmap")
    _write_executable(nmap, ELF_MAGIC + b"\x02\x01\x01" + b"\x00" * 40, 0o755)
    blob3 = encode_vfs_cap(permitted=caps_to_mask(["cap_net_raw", "cap_net_admin"]),
                           effective=True, version=2)
    if hasattr(os, "setxattr"):
        try:
            os.setxattr(nmap, XATTR_NAME_CAPS, blob3)
        except OSError:
            pass
    with open(dump, "a", encoding="utf-8") as f:
        f.write(f"{nmap}\t0x{blob3.hex()}\n")
    paths["nmap"] = nmap

    return paths


def run_demo(keep: bool = False) -> int:
    """Build a temp tree, audit it, verify expected detections. Exit 0/3."""
    print_header("OCapAudit — Demo / Self-Test")
    info("Building synthetic tree with planted setuid + capability findings…")
    paths = build_demo_tree()
    root = paths["root"]
    ok(f"Demo tree : {root}")

    # Preload caps from the dump (works even when setxattr failed).
    preloaded = parse_xattr_dump(Path(paths["caps_dump"]).read_text(encoding="utf-8"))

    report = scan_paths(
        [root],
        follow_symlinks=False,
        one_filesystem=False,
        max_files=10000,
        max_depth=32,
        excludes=[],
        use_getcap=False,
        progress=False,
        preloaded_caps=preloaded,
    )
    report = enrich_report(report, check_mounts=True, check_processes=False, root=root)

    render_report(report, min_severity="info", verbose=True)

    # ── expectations ──
    rule_hits = {f["rule_id"] for f in report.get("findings") or []}
    expected = {
        "SUID-INTERPRETER",     # fake setuid python3
        "SUID-SCRIPT",          # setuid shebang
        "CAP-SETUID-EQUIV",     # evilbin dangerous caps (or CAP-DANGER-WRITABLE)
        "CAP-RISKY-BINARY",     # nmap
        "MOUNT-MISSING-NOSUID", # /home and/or /tmp in demo fstab
    }
    # CAP-DANGER-WRITABLE OR CAP-DANGER-USEROWNED OR CAP-SETUID-EQUIV covers evilbin
    cap_ok = bool(rule_hits & {
        "CAP-SETUID-EQUIV", "CAP-DANGER-WRITABLE", "CAP-DANGER-USEROWNED", "CAP-FULLSET",
    })
    # Sensitive-path cap may or may not fire depending on path prefix matching
    # (demo root is under /tmp already on many systems).
    missing = set()
    if "SUID-INTERPRETER" not in rule_hits:
        # Some FSes silently drop the setuid bit — fall back to checking mode.
        st = classify_file(paths["setuid_python"])
        if st.get("is_setuid"):
            missing.add("SUID-INTERPRETER")
        else:
            warn("Filesystem stripped setuid bit on demo python — skipping that expectation.")
            expected.discard("SUID-INTERPRETER")
    if "SUID-SCRIPT" not in rule_hits:
        st = classify_file(paths["setuid_script"])
        if st.get("is_setuid"):
            missing.add("SUID-SCRIPT")
        else:
            warn("Filesystem stripped setuid bit on demo script — skipping that expectation.")
            expected.discard("SUID-SCRIPT")
    if not cap_ok:
        missing.add("CAP-DANGEROUS (evilbin)")
    if "CAP-RISKY-BINARY" not in rule_hits:
        missing.add("CAP-RISKY-BINARY")
    if "MOUNT-MISSING-NOSUID" not in rule_hits:
        missing.add("MOUNT-MISSING-NOSUID")

    # Clean binary must not appear in findings
    clean_hits = [f for f in report.get("findings") or [] if f.get("path") == paths["clean"]]
    clean_ok = len(clean_hits) == 0

    section("Self-test results")
    for rid in sorted(expected):
        if rid in rule_hits or (rid.startswith("CAP-") and cap_ok and rid == "CAP-SETUID-EQUIV"):
            ok(f"detected {rid}")
        elif rid == "CAP-SETUID-EQUIV" and cap_ok:
            ok(f"detected dangerous-cap family (via {sorted(rule_hits & {chr(0)}) or 'CAP-*'})")
        else:
            if rid in missing or rid not in rule_hits:
                err(f"MISSING {rid}")
    if clean_ok:
        ok("clean binary produced zero findings")
    else:
        err(f"clean binary unexpectedly flagged: {[f['rule_id'] for f in clean_hits]}")
        missing.add("CLEAN-FALSE-POSITIVE")

    # Unit-level asserts on the decoder / parser (always run).
    section("Decoder unit checks")
    try:
        blob = encode_vfs_cap(caps_to_mask(["cap_net_raw"]), effective=True, version=2)
        d = decode_vfs_cap(blob)
        assert d["version"] == 2 and d["effective"] and "cap_net_raw" in d["permitted_caps"]
        ok("v2 encode/decode round-trip")
        blob3 = encode_vfs_cap(caps_to_mask(["cap_setuid"]), effective=True, version=3, rootid=1000)
        d3 = decode_vfs_cap(blob3)
        assert d3["version"] == 3 and d3["rootid"] == 1000
        ok("v3 encode/decode with rootid")
        blob1 = encode_vfs_cap(caps_to_mask(["cap_kill"]), effective=False, version=1)
        d1 = decode_vfs_cap(blob1)
        assert d1["version"] == 1 and not d1["effective"]
        ok("v1 encode/decode")
        rec = parse_cap_text("cap_net_raw,cap_net_admin=ep")
        assert "cap_net_raw" in mask_to_caps(rec["permitted"])
        ok("libcap text parser")
        gc = parse_getcap_output("/bin/ping = cap_net_raw+ep\n/usr/bin/nmap cap_net_admin,cap_net_raw=ep\n")
        assert "/bin/ping" in gc and "/usr/bin/nmap" in gc
        ok("getcap output parser (old + new syntax)")
    except AssertionError as e:
        err(f"decoder unit check failed: {e}")
        missing.add("DECODER")
    except CapDecodeError as e:
        err(f"decoder error: {e}")
        missing.add("DECODER")

    if not keep:
        try:
            shutil.rmtree(root, ignore_errors=True)
            info(f"Removed demo tree {root}")
        except OSError:
            pass
    else:
        hint(f"Demo tree kept at {root}")

    if missing:
        err(f"Demo FAILED — missing: {', '.join(sorted(missing))}")
        return 3
    ok("Demo PASSED — all expected detections confirmed.")
    return 0
