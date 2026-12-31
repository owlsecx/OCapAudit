from __future__ import annotations

from .modules import module_compare
import sys
import time

from . import app as ui
from .identity import __website__
from .ansi import C, clear, color, pause, terminal_width
from .modules import module_about, module_baseline, module_caps_only, module_decode, module_demo, module_export_last, module_full_scan, module_mounts, module_offline_image, module_processes, module_rules, module_settings, module_setuid_only, module_single_path
from .ui import banner, err, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Audit",          "capabilities + setuid/setgid + mounts"),
    ("2",  C.GREEN,   "Capabilities Only",   "security.capability / getcap scan"),
    ("3",  C.GREEN,   "SetUID / SetGID Only","mode-bit enumeration & rules"),
    ("4",  C.CYAN,    "Offline Image",       "audit a mounted disk / chroot / rootfs"),
    ("5",  C.CYAN,    "Single Path",         "inspect one file or directory"),
    ("6",  C.CYAN,    "Mount / nosuid",      "fstab + mountinfo missing-nosuid check"),
    ("7",  C.CYAN,    "Process Caps",        "live CapAmb / CapInh / CapPrm audit"),
    ("8",  C.MAGENTA, "Decode / Encode",     "xattr blob & getcap text playground"),
    ("9",  C.MAGENTA, "Ruleset",             "list & inspect detection rules"),
    ("10", C.MAGENTA, "Baseline / Diff",     "snapshot & catch regressions"),
    ("11", C.BLUE,    "Demo / Self-Test",    "synthetic tree with expected findings"),
    ("12", C.BLUE,    "Export Last Report",  "TXT / MD / JSON / CSV / SARIF / HTML"),
    ("C",  C.BLUE,    "Compare Reports",     "two saved JSON reports"),
    ("S",  C.YELLOW,  "Settings",            "paths, excludes, severity, save dir"),
    ("A",  C.YELLOW,  "About",               "version, safety, rules overview"),
    ("X",  C.RED,     "Exit",                ""),
]


_DISPATCH = {
    "1":  module_full_scan,
    "2":  module_caps_only,
    "3":  module_setuid_only,
    "4":  module_offline_image,
    "5":  module_single_path,
    "6":  module_mounts,
    "7":  module_processes,
    "8":  module_decode,
    "9":  module_rules,
    "10": module_baseline,
    "11": module_demo,
    "12": module_export_last,
    "C":  module_compare,
    "S":  module_settings,
    "A":  module_about,
}


def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}{color(f'{label:<22}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
