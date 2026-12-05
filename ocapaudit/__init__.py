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

__version__ = "1.0.1"
__author__ = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
