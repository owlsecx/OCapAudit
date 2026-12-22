<h1 align="center">🦉 OCapAudit</h1>

<p align="center"><b>Linux File Capabilities &amp; SetUID Auditor</b><br/>
getcap · VFS xattr · setuid/setgid · ambient caps · mounts · CWE · MITRE T1548</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OHarden-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OHarden"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps stdlib only"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCapAudit/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only systems you own or are authorised to assess. OCapAudit is read-only. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OCapAudit is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OCapAudit finds the Linux privilege-escalation surface that `ls -l` misses:
file capabilities set via VFS xattr (`getcap`), setuid/setgid binaries,
ambient/inherited capabilities on running processes, and mount options that
neutralise (or fail to neutralise) them. It evaluates each against a rule set
mapped to CWE and MITRE **T1548**, grades the exposure, and prints remediation.

---

## 💭 Why I built this

`setuid` is the obvious half of the Linux privesc surface; file capabilities are
the half everyone forgets. A binary with `cap_setuid+ep` is as dangerous as a
setuid-root one, but it doesn't show up as `rwsr-xr-x` — you have to go looking
with `getcap`. I wanted one auditor that enumerates both, knows which individual
capabilities are actually dangerous (and why), checks whether `nosuid` mounts
defang them, and ranks the findings — so the privesc review is one command, not
a scavenger hunt. That is OCapAudit.

---

## ✨ Features

- **File capabilities** via `getcap` and direct VFS `security.capability` xattr decode
- **setuid / setgid** binary discovery and classification
- **Ambient / inherited** capabilities on live processes
- **Mount / fstab** analysis (`nosuid` coverage)
- Rule evaluation with a per-capability **capability lore** catalogue
- CWE + MITRE **T1548** mapping, weighted grade, remediation and top actions
- `--demo` self-test; exports TXT / JSON / CSV / SARIF; interactive menu + CLI

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OCapAudit` from the
[v1.0 release](https://github.com/owlsecx/OCapAudit/releases/tag/v1.0):

```bash
chmod +x OCapAudit
./OCapAudit
```

**From source:**

```bash
git clone https://github.com/owlsecx/OCapAudit.git
cd OCapAudit
python3 -m ocapaudit --help
```

---

## 🚀 Usage

```bash
OCapAudit                                 # interactive menu
OCapAudit --demo                          # self-test with synthetic files
OCapAudit --scan /                        # audit the live filesystem
OCapAudit --scan / --format sarif -o caps.sarif
OCapAudit --list-rules
```

Run `python3 -m ocapaudit` with no arguments for the interactive menu where available. `--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
ocapaudit/
ocapaudit/__init__.py
ocapaudit/__main__.py
ocapaudit/ansi.py
ocapaudit/app.py
ocapaudit/capabilities.py
ocapaudit/classify.py
ocapaudit/cli.py
ocapaudit/configuration.py
ocapaudit/demo.py
ocapaudit/entry.py
ocapaudit/findings.py
ocapaudit/fstab.py
ocapaudit/getcap.py
ocapaudit/live_audit.py
ocapaudit/menu.py
ocapaudit/modules.py
ocapaudit/reference.py
ocapaudit/rendering.py
ocapaudit/rule_evaluation.py
ocapaudit/ruleset.py
ocapaudit/save.py
ocapaudit/severity_model.py
ocapaudit/ui.py
ocapaudit/walker.py
ocapaudit/xattr.py
```

---

## 🔍 Transparency

OCapAudit is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OCapAudit/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
