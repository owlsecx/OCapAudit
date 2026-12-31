# OCapAudit — Linux file-capabilities & setuid/setgid auditor (read-only).
#
# Enumerates file capabilities (getcap / VFS xattr), setuid/setgid binaries,
# ambient/inherited capabilities and mount options, evaluates them against a
# rule set (CWE + MITRE T1548), grades the exposure and prints remediation.
# Read-only — it inspects the filesystem without changing anything.
#
# Author  : khaled.s.haddad
# Website : owlsec.org
# License : GPL-3.0

from .identity import __author__, __license__, __version__, __website__
