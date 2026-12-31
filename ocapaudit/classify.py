from __future__ import annotations

import os
import stat
from typing import Any, Dict, Optional

from .capabilities import ESCALATION_CAPS

ELF_MAGIC = b"\x7fELF"


SCRIPT_INTERPRETERS = {
    "python", "python2", "python3", "python3.8", "python3.9", "python3.10",
    "python3.11", "python3.12", "python3.13",
    "perl", "perl5", "ruby", "ruby2", "ruby3", "lua", "luajit", "nodejs",
    "node", "php", "php8", "php7", "tclsh", "wish", "expect", "ash", "bash",
    "sh", "dash", "csh", "tcsh", "zsh", "ksh", "fish", "busybox", "env",
}


INTERPRETER_NAMES = SCRIPT_INTERPRETERS | {
    "ld-linux.so.2", "ld-linux-x86-64.so.2", "ld.so", "ld-musl-x86_64.so.1",
}


RISKY_BINARIES: Dict[str, Dict[str, Any]] = {
    "nmap":       {"caps": {"cap_net_raw", "cap_net_admin"}, "why": "scripting engine + raw sockets (NSE can shell out)"},
    "tcpdump":    {"caps": {"cap_net_raw", "cap_net_admin"}, "why": "packet capture with writable -w / -z"},
    "dumpcap":    {"caps": {"cap_net_raw", "cap_net_admin"}, "why": "wireshark dumpcap can write PCAP as root-equivalent"},
    "python":     {"caps": ESCALATION_CAPS, "why": "interpreter can call setuid / open files / exec"},
    "python3":    {"caps": ESCALATION_CAPS, "why": "interpreter can call setuid / open files / exec"},
    "perl":       {"caps": ESCALATION_CAPS, "why": "interpreter with file / process control"},
    "ruby":       {"caps": ESCALATION_CAPS, "why": "interpreter with file / process control"},
    "php":        {"caps": ESCALATION_CAPS, "why": "interpreter with file / process control"},
    "node":       {"caps": ESCALATION_CAPS, "why": "JS runtime can spawn shells / open files"},
    "nodejs":     {"caps": ESCALATION_CAPS, "why": "JS runtime can spawn shells / open files"},
    "lua":        {"caps": ESCALATION_CAPS, "why": "Lua can os.execute / io.open"},
    "vim":        {"caps": ESCALATION_CAPS | {"cap_dac_read_search"}, "why": "GTFOBins: :!sh / :r /etc/shadow"},
    "nvim":       {"caps": ESCALATION_CAPS, "why": "GTFOBins neovim"},
    "emacs":      {"caps": ESCALATION_CAPS, "why": "GTFOBins emacs"},
    "less":       {"caps": ESCALATION_CAPS, "why": "GTFOBins less: !sh"},
    "more":       {"caps": ESCALATION_CAPS, "why": "GTFOBins more: !sh"},
    "man":        {"caps": ESCALATION_CAPS, "why": "GTFOBins man: !sh"},
    "find":       {"caps": ESCALATION_CAPS, "why": "GTFOBins find -exec"},
    "awk":        {"caps": ESCALATION_CAPS, "why": "GTFOBins awk"},
    "gawk":       {"caps": ESCALATION_CAPS, "why": "GTFOBins gawk"},
    "sed":        {"caps": ESCALATION_CAPS, "why": "GTFOBins sed"},
    "tar":        {"caps": ESCALATION_CAPS, "why": "GTFOBins tar --checkpoint-action"},
    "cp":         {"caps": {"cap_dac_override", "cap_dac_read_search", "cap_fowner", "cap_chown"},
                   "why": "copy sensitive files or overwrite"},
    "mv":         {"caps": {"cap_dac_override", "cap_fowner", "cap_chown"}, "why": "overwrite / move protected files"},
    "dd":         {"caps": {"cap_sys_rawio", "cap_dac_override"}, "why": "raw disk read/write"},
    "strace":     {"caps": {"cap_sys_ptrace"}, "why": "attach to any process"},
    "gdb":        {"caps": {"cap_sys_ptrace"}, "why": "attach / inject into any process"},
    "ltrace":     {"caps": {"cap_sys_ptrace"}, "why": "attach to any process"},
    "perf":       {"caps": {"cap_sys_admin", "cap_perfmon", "cap_bpf"}, "why": "privileged observability"},
    "bpftool":    {"caps": {"cap_bpf", "cap_sys_admin", "cap_perfmon"}, "why": "load BPF / map kernel memory"},
    "ip":         {"caps": {"cap_net_admin", "cap_net_raw"}, "why": "iproute2 can reconfigure network"},
    "arping":     {"caps": {"cap_net_raw"}, "why": "ARP spoofing"},
    "ping":       {"caps": {"cap_net_raw"}, "why": "usually intentional; escalate only if writable"},
    "traceroute": {"caps": {"cap_net_raw"}, "why": "usually intentional"},
}


SENSITIVE_PATH_PREFIXES = (
    "/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/", "/var/www/",
    "/opt/user/", "/usr/local/src/", "/srv/",
)


WORLD_WRITABLE_MASK = 0o002


GROUP_WRITABLE_MASK = 0o020


def basename_of(path: str) -> str:
    return os.path.basename(path).lower().split(".")[0]


def read_shebang(path: str, nbytes: int = 256) -> Optional[str]:
    try:
        with open(path, "rb") as f:
            head = f.read(nbytes)
    except OSError:
        return None
    if not head.startswith(b"#!"):
        return None
    line = head[2:].split(b"\n", 1)[0].decode("utf-8", "replace").strip()
    return line


def classify_file(path: str, st: Optional[os.stat_result] = None) -> Dict[str, Any]:
    """Classify a path: elf / script / other, interpreter name, ownership, modes."""
    info: Dict[str, Any] = {
        "path": path, "kind": "other", "interpreter": None, "shebang": None,
        "is_setuid": False, "is_setgid": False, "is_sticky": False,
        "mode": 0, "mode_oct": "0000", "uid": -1, "gid": -1,
        "owner_root": False, "world_writable": False, "group_writable": False,
        "user_owned": False, "size": 0, "nlink": 0, "inode": 0, "dev": 0,
        "is_dir": False, "is_link": False, "is_reg": False, "exists": False,
        "error": None,
    }
    try:
        if st is None:
            st = os.lstat(path)
        info["exists"] = True
        mode = st.st_mode
        info["mode"] = mode
        info["mode_oct"] = f"{stat.S_IMODE(mode):04o}"
        info["uid"] = st.st_uid
        info["gid"] = st.st_gid
        info["size"] = st.st_size
        info["nlink"] = st.st_nlink
        info["inode"] = st.st_ino
        info["dev"] = st.st_dev
        info["is_link"] = stat.S_ISLNK(mode)
        info["is_dir"] = stat.S_ISDIR(mode)
        info["is_reg"] = stat.S_ISREG(mode)
        info["is_setuid"] = bool(mode & stat.S_ISUID)
        info["is_setgid"] = bool(mode & stat.S_ISGID)
        info["is_sticky"] = bool(mode & stat.S_ISVTX)
        info["owner_root"] = st.st_uid == 0
        info["world_writable"] = bool(stat.S_IMODE(mode) & WORLD_WRITABLE_MASK)
        info["group_writable"] = bool(stat.S_IMODE(mode) & GROUP_WRITABLE_MASK)
        info["user_owned"] = st.st_uid not in (0, -1) and st.st_uid == (os.geteuid() if hasattr(os, "geteuid") else -1)
        # Prefer real-owner check: any non-root uid is "user-owned" for our rules.
        if st.st_uid != 0:
            info["user_owned"] = True
        if info["is_link"] or info["is_dir"] or not info["is_reg"]:
            return info
        try:
            with open(path, "rb") as f:
                magic = f.read(4)
        except OSError:
            return info
        if magic == ELF_MAGIC:
            info["kind"] = "elf"
            return info
        if magic[:2] == b"#!":
            shebang = read_shebang(path) or ""
            info["shebang"] = shebang
            info["kind"] = "script"
            # Extract interpreter basename: "#!/usr/bin/env python3 -u" → python3
            parts = shebang.split()
            interp = ""
            if parts:
                if os.path.basename(parts[0]) == "env" and len(parts) > 1:
                    interp = os.path.basename(parts[1])
                else:
                    interp = os.path.basename(parts[0])
            info["interpreter"] = interp.lower()
            return info
        # Some scripts lack a shebang but have known names.
        bn = basename_of(path)
        if bn in SCRIPT_INTERPRETERS:
            info["kind"] = "elf"  # named interpreter binary without shebang check
        return info
    except OSError as e:
        info["error"] = str(e)
        return info


def path_is_sensitive(path: str) -> bool:
    p = os.path.normpath(path)
    # Exact /tmp, /var/tmp, /dev/shm, /home, /root
    if p in ("/tmp", "/var/tmp", "/dev/shm", "/home", "/root"):
        return True
    return any(p.startswith(pref) for pref in SENSITIVE_PATH_PREFIXES)


def is_interpreter_binary(path: str, meta: Dict[str, Any]) -> bool:
    bn = basename_of(path)
    if bn in SCRIPT_INTERPRETERS:
        return True
    # Match python3.11, perl5.36, etc.
    for name in SCRIPT_INTERPRETERS:
        if bn.startswith(name) and (len(bn) == len(name) or bn[len(name)] in ".-"):
            return True
    return False
