from __future__ import annotations

from typing import Any, Dict, List, Optional, Set

RuleFn = Any  # Callable[[Dict], List[Dict]]


class Rule:
    __slots__ = ("id", "name", "severity", "cwe", "mitre", "category",
                 "description", "remediation", "tags", "enabled")

    def __init__(self, rid: str, name: str, severity: str, cwe: str, mitre: str,
                 category: str, description: str, remediation: str,
                 tags: Optional[List[str]] = None) -> None:
        self.id = rid
        self.name = name
        self.severity = severity
        self.cwe = cwe
        self.mitre = mitre
        self.category = category
        self.description = description
        self.remediation = remediation
        self.tags = tags or []
        self.enabled = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id, "name": self.name, "severity": self.severity,
            "cwe": self.cwe, "mitre": self.mitre, "category": self.category,
            "description": self.description, "remediation": self.remediation,
            "tags": self.tags, "enabled": self.enabled,
        }


def _build_rules() -> List[Rule]:
    R = Rule
    return [
        R("CAP-DANGER-WRITABLE",
          "Dangerous capability on a world-/group-writable binary",
          "critical", "CWE-732", "T1548.001", "capabilities",
          "A binary with a root-equivalent capability is writable by non-owners. "
          "An attacker can replace the binary and keep the capability bits.",
          "chmod go-w PATH ; or setcap -r PATH ; investigate how the writable bit appeared.",
          ["writable", "dangerous-cap"]),
        R("CAP-DANGER-USEROWNED",
          "Dangerous capability on a user-owned binary",
          "critical", "CWE-732", "T1548.001", "capabilities",
          "A non-root-owned file holds a root-equivalent capability. The owner can "
          "replace the binary and inherit the privilege.",
          "setcap -r PATH ; chown root:root PATH ; review package provenance.",
          ["user-owned", "dangerous-cap"]),
        R("CAP-FULLSET",
          "File grants a near-complete capability set",
          "critical", "CWE-250", "T1548.001", "capabilities",
          "permitted bitmask covers ≥ 32 capabilities (or =ep). Equivalent to setuid root.",
          "setcap -r PATH ; replace with least-privilege capabilities.",
          ["full-cap"]),
        R("CAP-SETUID-EQUIV",
          "File capability is root-equivalent (cap_setuid / dac_override / sys_admin / …)",
          "high", "CWE-250", "T1548.001", "capabilities",
          "One or more of the headline dangerous capabilities is present.",
          "setcap -r PATH  # or drop to the minimum required; document the exception.",
          ["dangerous-cap"]),
        R("CAP-INHERITABLE",
          "File has inheritable capabilities (ambient/inherited risk)",
          "medium", "CWE-250", "T1548.001", "capabilities",
          "Inheritable capabilities can be raised into ambient by an unprivileged "
          "process that shares the bounding set, enabling persistent privilege.",
          "setcap -r PATH ; prefer permitted+effective only (cap=ep) without inheritable.",
          ["inheritable", "ambient"]),
        R("CAP-ON-SCRIPT",
          "File capabilities attached to a script / interpreter-driven file",
          "high", "CWE-250", "T1548.001", "capabilities",
          "Linux ignores file capabilities on scripts (the kernel looks at the "
          "interpreter). Presence usually indicates a mistaken setcap or a backdoor attempt.",
          "setcap -r PATH ; capabilities belong on ELF binaries, never on scripts.",
          ["script"]),
        R("CAP-ON-INTERPRETER",
          "Dangerous capability on a scripting-language interpreter",
          "critical", "CWE-250", "T1548.001", "capabilities",
          "python/perl/ruby/lua/node/… with cap_setuid / dac_override / sys_admin is "
          "an instant root shell (GTFOBins).",
          "setcap -r PATH ; never grant elevated caps to language runtimes.",
          ["interpreter", "gtfobins"]),
        R("CAP-SENSITIVE-PATH",
          "Capabilities on a binary under tmp / home / world-writable tree",
          "high", "CWE-732", "T1548.001", "capabilities",
          "Capabilities under /tmp, /home, /dev/shm or similar are almost never "
          "legitimate and survive poorly across mounts.",
          "setcap -r PATH ; move the binary out of the sensitive tree.",
          ["tmp", "home"]),
        R("CAP-RISKY-BINARY",
          "Known-risky package binary with elevated capabilities",
          "medium", "CWE-250", "T1548.001", "capabilities",
          "nmap / tcpdump / dumpcap / editors / find / awk / … with elevated caps "
          "are classic privilege-escalation trampolines (GTFOBins).",
          "setcap -r PATH ; or drop to the absolute minimum (e.g. ping needs only cap_net_raw+ep).",
          ["gtfobins", "package"]),
        R("CAP-NAMESPACED",
          "VFS capability v3 with non-zero rootid (user-namespace scoped)",
          "low", "CWE-250", "T1548.001", "capabilities",
          "A namespaced capability is scoped to a user namespace. Still review; "
          "misconfigured rootid=0 is equivalent to a host capability.",
          "Inspect rootid; setcap -r PATH if not required inside the namespace.",
          ["namespace"]),
        R("CAP-MALFORMED",
          "Malformed security.capability xattr",
          "medium", "CWE-345", "T1548.001", "capabilities",
          "The xattr does not decode to a valid v1/v2/v3 structure. May be corruption "
          "or an attempt to confuse tooling.",
          "setfattr -x security.capability PATH ; re-apply a known-good setcap if needed.",
          ["malformed"]),
        R("SUID-INTERPRETER",
          "Setuid/setgid bit on a scripting-language interpreter",
          "critical", "CWE-273", "T1548.001", "setuid",
          "A setuid python/perl/ruby/lua/node/… is an instant root shell.",
          "chmod u-s,g-s PATH ; never ship interpreters setuid.",
          ["interpreter", "setuid"]),
        R("SUID-SCRIPT",
          "Setuid/setgid bit on a script (shebang)",
          "high", "CWE-273", "T1548.001", "setuid",
          "Most kernels ignore setuid on scripts (and for good reason). Presence is "
          "almost always a misconfiguration or an attempted backdoor.",
          "chmod u-s,g-s PATH ; convert to a small setuid helper ELF if truly needed.",
          ["script", "setuid"]),
        R("SUID-WORLD-WRITABLE",
          "Setuid/setgid binary that is world- or group-writable",
          "critical", "CWE-732", "T1548.001", "setuid",
          "Writable setuid binary = attacker-controlled root code.",
          "chmod go-w PATH ; chmod u-s,g-s PATH if the setuid bit is not required.",
          ["writable", "setuid"]),
        R("SUID-USEROWNED",
          "Setuid/setgid bit on a non-root-owned binary",
          "critical", "CWE-732", "T1548.001", "setuid",
          "Owner can replace the binary and keep the setuid bit → root.",
          "chown root:root PATH ; chmod u-s,g-s PATH if not required.",
          ["user-owned", "setuid"]),
        R("SUID-SENSITIVE-PATH",
          "Setuid/setgid binary under tmp / home / world-writable tree",
          "critical", "CWE-732", "T1548.001", "setuid",
          "Setuid under /tmp or $HOME is a classic persistence / privesc implant.",
          "chmod u-s,g-s PATH ; quarantine the binary.",
          ["tmp", "home", "setuid"]),
        R("SUID-GTFOBINS",
          "Setuid/setgid on a known GTFOBins / living-off-the-land binary",
          "high", "CWE-273", "T1548.001", "setuid",
          "Editors, find, awk, tar, nmap scripting, … with setuid are trivial shells.",
          "chmod u-s,g-s PATH ; remove the package if unused.",
          ["gtfobins", "setuid"]),
        R("SUID-UNUSUAL",
          "Setuid root binary outside the expected package set",
          "medium", "CWE-273", "T1548.001", "setuid",
          "Setuid root binaries should be rare and package-managed. Anything else "
          "deserves review.",
          "Verify package provenance (dpkg -S / rpm -qf); chmod u-s PATH if unexpected.",
          ["setuid", "unusual"]),
        R("SGID-WORLD-WRITABLE",
          "Setgid binary that is world-writable",
          "high", "CWE-732", "T1548.001", "setgid",
          "Writable setgid binary lets an attacker execute as the privileged group.",
          "chmod o-w PATH ; chmod g-s PATH if the setgid bit is not required.",
          ["writable", "setgid"]),
        R("MOUNT-MISSING-NOSUID",
          "Filesystem that hosts user content lacks the nosuid mount option",
          "medium", "CWE-732", "T1548.001", "mounts",
          "/home, /tmp, /var/tmp, /dev/shm and removable media should be mounted "
          "nosuid,nodev,noexec (or at least nosuid) to stop planted setuid binaries.",
          "Add nosuid to the mount options in /etc/fstab and remount.",
          ["mount", "nosuid"]),
        R("PROC-AMBIENT",
          "Running process has non-empty ambient capability set",
          "high", "CWE-250", "T1548.001", "process",
          "Ambient capabilities persist across execve and are inherited by children — "
          "a powerful persistence primitive (kernel ≥ 4.3).",
          "Clear ambient caps (prctl PR_CAP_AMBIENT_CLEAR_ALL) in the service; "
          "review AmbientCapabilities= in the unit file.",
          ["ambient", "process"]),
        R("PROC-INHERITABLE",
          "Running process has non-empty inheritable capability set",
          "medium", "CWE-250", "T1548.001", "process",
          "Inheritable caps can be raised into ambient by the process itself.",
          "Drop inheritable caps; use AmbientCapabilities= / CapabilityBoundingSet= carefully.",
          ["inheritable", "process"]),
        R("PROC-FULLCAP",
          "Non-root process has a near-complete permitted capability set",
          "critical", "CWE-250", "T1548.001", "process",
          "A non-uid-0 process with most capabilities is effectively root.",
          "Tighten CapabilityBoundingSet= ; drop privileges after setup.",
          ["process", "full-cap"]),
    ]


RULES: List[Rule] = _build_rules()


RULES_BY_ID: Dict[str, Rule] = {r.id: r for r in RULES}


KNOWN_SUID: Set[str] = {
    "sudo", "su", "passwd", "chsh", "chfn", "newgrp", "gpasswd", "mount", "umount",
    "ping", "ping6", "traceroute", "traceroute6", "pkexec", "fusermount", "fusermount3",
    "ntfs-3g", "ssh-keysign", "ssh-agent", "crontab", "at", "expiry", "chage",
    "unix_chkpwd", "pam_timestamp_check", "polkit-agent-helper-1", "dbus-daemon-launch-helper",
    "Xorg.wrap", "chrome-sandbox", "firejail", "mtr-packet", "ksu", "kgrantpty",
    "staprun", "locate", "mlocate", "plocate", "snap-confine", "ubuntu-core-launcher",
    "dotlockfile", "mail-lock", "procmail", "screen", "write", "wall", "pt_chown",
}
