"""Keyword + emitter analysis over a captured syslog file.

The captures are ~10-13 MB of plain text with this line shape:

    <seq> <rx-HH:MM:SS.mmm> <dev date> iPhone <proc>[(<subsys>)](<pid>) <Lvl>: <msg>

PowerShell's $Matches pipeline falls over on these (continuation lines have no
prefix at all), so this does the grouping in Python.

Usage:
  python lab\\tools\\logscan.py lab\\logs\\ui-assist.log [--kw word ...]
"""
from __future__ import annotations

import argparse
import collections
import pathlib
import re
import sys

LINE = re.compile(
    r"^\s*(\d+)\s+(\d\d:\d\d:\d\d\.\d+)\s+"       # seq, local receive time
    r"\w{3}\s+\d+\s+\d\d:\d\d:\d\d\s+iPhone\s+"   # device date + host
    r"([A-Za-z0-9_.\-]+)(?:\(([^)]*)\))?\[(\d+)\]\s+<(\w+)>:\s?(.*)$"
)

DEFAULT_KEYWORDS = [
    "isActivated", "Activation State", "buddyComplete", "SetupDone",
    "Setup is not completed", "BrickState", "SBHomeScreen", "home screen",
    "Buddy Activate", "ActivationController", "BuddyActivationFlow",
    "Emergency", "power off", "SOS", "assistiveTouch", "AssistiveTouch",
    "HNDWindow", "SBFLockScreen", "unlock", "Unlock", "lock screen",
    "Lock Screen", "didFinishLaunching", "SBApplication", "present",
    "dismiss", "scene", "Scene",
]


def scan(path: pathlib.Path, keywords: list[str]) -> None:
    emitters: collections.Counter[str] = collections.Counter()
    subsys: collections.Counter[str] = collections.Counter()
    hits: dict[str, list[str]] = {k: [] for k in keywords}
    n = 0
    unparsed = 0

    with path.open(encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            if raw.startswith("#"):
                continue
            n += 1
            m = LINE.match(raw)
            if not m:
                unparsed += 1
                continue
            _seq, ts, proc, subsystem, pid, level, msg = m.groups()
            emitters[proc] += 1
            if subsystem:
                subsys[f"{proc}/{subsystem}"] += 1
            low = msg.lower()
            for k in keywords:
                if k.lower() in low and len(hits[k]) < 40:
                    hits[k].append(f"{ts} {proc}[{pid}] {level}: {msg[:230]}")

    print(f"== {path.name}: {n} parsed lines, {unparsed} unparsed ==\n")
    print("-- emitters (top 20) --")
    for name, c in emitters.most_common(20):
        print(f"   {c:7d}  {name}")
    print("\n-- emitter/subsystem (top 20) --")
    for name, c in subsys.most_common(20):
        print(f"   {c:7d}  {name}")
    print("\n-- keyword hits --")
    for k in keywords:
        v = hits[k]
        print(f"\n### {k}  ({len(v)} shown)")
        for line in v[:12]:
            print(f"   {line}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--kw", nargs="*", default=None)
    a = ap.parse_args()
    scan(pathlib.Path(a.log), a.kw or DEFAULT_KEYWORDS)
