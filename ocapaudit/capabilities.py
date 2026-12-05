from __future__ import annotations

from typing import Dict, Iterable, List, Set, Tuple

CAPABILITIES: Dict[int, Tuple[str, str, str]] = {
    0:  ("cap_chown",              "danger", "change ownership of any file"),
    1:  ("cap_dac_override",       "root",   "bypass file read/write/execute permission checks"),
    2:  ("cap_dac_read_search",    "danger", "bypass file read & directory search checks (read /etc/shadow)"),
    3:  ("cap_fowner",             "root",   "bypass owner checks: chmod/utime any file"),
    4:  ("cap_fsetid",             "danger", "keep setuid/setgid bits when modifying files"),
    5:  ("cap_kill",               "elev",   "send signals to any process"),
    6:  ("cap_setgid",             "root",   "arbitrary setgid/setgroups (become any group)"),
    7:  ("cap_setuid",             "root",   "arbitrary setuid (become uid 0)"),
    8:  ("cap_setpcap",            "danger", "modify capability sets / bounding set"),
    9:  ("cap_linux_immutable",    "elev",   "set immutable / append-only flags"),
    10: ("cap_net_bind_service",   "low",    "bind to ports below 1024"),
    11: ("cap_net_broadcast",      "low",    "socket broadcast / multicast"),
    12: ("cap_net_admin",          "danger", "network admin: interfaces, routes, firewall, sniff setup"),
    13: ("cap_net_raw",            "elev",   "raw & packet sockets (sniff / spoof)"),
    14: ("cap_ipc_lock",           "low",    "lock memory (mlock)"),
    15: ("cap_ipc_owner",          "elev",   "bypass System V IPC permission checks"),
    16: ("cap_sys_module",         "root",   "load / unload kernel modules"),
    17: ("cap_sys_rawio",          "root",   "raw I/O: /dev/mem, /dev/kmem, ioperm, iopl"),
    18: ("cap_sys_chroot",         "elev",   "use chroot()"),
    19: ("cap_sys_ptrace",         "root",   "ptrace any process (inject into root processes)"),
    20: ("cap_sys_pacct",          "low",    "configure process accounting"),
    21: ("cap_sys_admin",          "root",   "catch-all admin: mount, namespaces, bpf, ... (\"the new root\")"),
    22: ("cap_sys_boot",           "elev",   "reboot / kexec_load"),
    23: ("cap_sys_nice",           "low",    "raise priority, set scheduling of any process"),
    24: ("cap_sys_resource",       "elev",   "override resource limits / quotas"),
    25: ("cap_sys_time",           "elev",   "set the system clock"),
    26: ("cap_sys_tty_config",     "low",    "vhangup / privileged tty ioctls"),
    27: ("cap_mknod",              "danger", "create device special files"),
    28: ("cap_lease",              "low",    "take file leases"),
    29: ("cap_audit_write",        "low",    "write to the kernel audit log"),
    30: ("cap_audit_control",      "elev",   "configure / disable kernel auditing"),
    31: ("cap_setfcap",            "root",   "set file capabilities on any file"),
    32: ("cap_mac_override",       "danger", "override Mandatory Access Control (SELinux/Smack)"),
    33: ("cap_mac_admin",          "danger", "configure MAC policy"),
    34: ("cap_syslog",             "elev",   "privileged syslog ops; read kernel addresses"),
    35: ("cap_wake_alarm",         "low",    "trigger wake alarms"),
    36: ("cap_block_suspend",      "low",    "block system suspend"),
    37: ("cap_audit_read",         "low",    "read audit log via multicast netlink"),
    38: ("cap_perfmon",            "elev",   "privileged perf / observability"),
    39: ("cap_bpf",                "danger", "privileged BPF operations"),
    40: ("cap_checkpoint_restore", "elev",   "checkpoint/restore helpers (set_tid, ns_last_pid)"),
}


CAP_LAST = max(CAPABILITIES)


CAP_BY_NAME: Dict[str, int] = {v[0]: k for k, v in CAPABILITIES.items()}


DANGEROUS_CAPS: Set[str] = {
    "cap_sys_admin", "cap_sys_ptrace", "cap_dac_override", "cap_setuid", "cap_setgid",
    "cap_net_admin", "cap_sys_module", "cap_sys_rawio", "cap_fowner",
}


ESCALATION_CAPS: Set[str] = DANGEROUS_CAPS | {
    "cap_chown", "cap_dac_read_search", "cap_setfcap", "cap_setpcap", "cap_bpf",
    "cap_mknod", "cap_fsetid", "cap_mac_override", "cap_mac_admin",
}


CAP_ABUSE: Dict[str, str] = {
    "cap_setuid":          "process can call setuid(0) → instant root shell",
    "cap_setgid":          "process can join group 0 / shadow / disk → read secrets or raw disks",
    "cap_dac_override":    "write /etc/passwd, /etc/sudoers or root's authorized_keys",
    "cap_dac_read_search": "read /etc/shadow, SSH host keys, any file (open_by_handle_at shocker)",
    "cap_fowner":          "chmod u+s or chmod 777 any file, including /etc/shadow",
    "cap_chown":           "chown /etc/shadow or /etc/sudoers to the attacker",
    "cap_sys_admin":       "mount over /etc, bpf, namespaces, cgroup release_agent escape",
    "cap_sys_ptrace":      "attach to a root process and inject shellcode",
    "cap_sys_module":      "insmod a malicious kernel module (ring-0 rootkit)",
    "cap_sys_rawio":       "read/write /dev/mem, /dev/sda directly",
    "cap_net_admin":       "reconfigure firewall/routes, MITM traffic, manipulate interfaces",
    "cap_net_raw":         "sniff traffic and forge packets (ARP/DNS spoofing)",
    "cap_setfcap":         "grant any capability (e.g. cap_setuid) to any binary",
    "cap_setpcap":         "raise inheritable caps, alter bounding set",
    "cap_bpf":             "load BPF programs; kernel memory read primitives",
    "cap_mknod":           "create a block device node for the root disk",
    "cap_fsetid":          "retain setuid bits after modifying a binary",
    "cap_mac_override":    "bypass SELinux / AppArmor / Smack policy",
    "cap_mac_admin":       "rewrite the MAC policy",
    "cap_kill":            "kill security daemons / signal root processes",
    "cap_sys_chroot":      "chroot tricks combined with writable dirs (CVE-style escapes)",
    "cap_syslog":          "leak kernel addresses (KASLR bypass)",
    "cap_sys_boot":        "kexec a new kernel",
}


def cap_name(n: int) -> str:
    if n in CAPABILITIES:
        return CAPABILITIES[n][0]
    return f"cap_{n}"


def cap_tier(name: str) -> str:
    n = CAP_BY_NAME.get(name.lower())
    if n is None:
        return "elev"
    return CAPABILITIES[n][1]


def mask_to_caps(mask: int) -> List[str]:
    out = []
    for bit in range(64):
        if mask & (1 << bit):
            out.append(cap_name(bit))
    return out


def caps_to_mask(names: Iterable[str]) -> int:
    m = 0
    for nm in names:
        n = CAP_BY_NAME.get(nm.lower().strip())
        if n is not None:
            m |= 1 << n
    return m


FULL_MASK = (1 << (CAP_LAST + 1)) - 1
