<h1 align="center">🦉 OCapAudit</h1>

<p align="center"><b>Linux File Capabilities &amp; SetUID Auditor</b><br/>
getcap · VFS xattr · setuid/setgid · ambient caps · mounts · CWE · MITRE T1548</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OHarden-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCapAudit/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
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
- `--demo` self-test; exports HTML / TXT / JSON / CSV / SARIF; interactive menu + CLI
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a dump without any file capability is refused instead of graded

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OCapAudit` from the
[v2.0.0 release](https://github.com/owlsecx/OCapAudit/releases/tag/v2.0.0):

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
OCapAudit --scan                          # audit the live filesystem
OCapAudit --scan --format sarif -o caps.sarif
OCapAudit --list-rules
OCapAudit --root ./image -o report.html            # the file name decides the format
OCapAudit --root ./image --accept accepted.json    # known exceptions, see below
OCapAudit --getcap-file caps.txt          # judge a getcap -r dump of another machine
OCapAudit --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or nothing to grade, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed
or `--diff --fail-on-regression` found a regression.

### Accepted findings

```json
[
  {"rule": "CAP-SETUID-EQUIV", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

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
ocapaudit/accepted.py
ocapaudit/compare.py
ocapaudit/html_report.py
ocapaudit/htmlkit.py
ocapaudit/identity.py
ocapaudit/interrupt.py
ocapaudit/view.py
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
