"""Build the public tree of skip-active-ios-27 from the private workspace.

Copies only the research documents, rewrites every device identifier and local
path to a placeholder, and verifies that no sensitive token survives.

Device literals are read from the environment rather than hardcoded: this file
is committed, and literals written here would leak the exact identifiers it
exists to remove. Export them before running:

    export DEVICE_UDID=... ECID=... DEVICE_SERIAL=... IMEI=... IMEI2=...
    export MEID=... MLB_SERIAL=... WIFI_ADDRESS=... BLUETOOTH_ADDRESS=...
    export ETHERNET_ADDRESS=...
    python scripts/sanitize_release.py

    python scripts/sanitize_release.py
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parent.parent
TARGET = Path(r"D:\Pentesting\rea\tmp\opencode\skip-active-ios-27")

SOURCES = [
    (WORKSPACE / "ACTIVATION-LOCK-RESEARCH.md", TARGET / "RESEARCH.md"),
]
for i in range(14):
    for path in sorted((WORKSPACE / "docs").glob(f"{i:02d}-*.md")):
        SOURCES.append((path, TARGET / "docs" / path.name))
SOURCES.append((WORKSPACE / "docs" / "README.md", TARGET / "docs" / "README.md"))

# Only non-empty entries are applied, so an unset variable degrades to "no rule"
# rather than collapsing every identifier into one placeholder.
DEVICE_LITERALS: dict[str, str] = {
    key: os.environ.get(key, "")
    for key in (
        "DEVICE_UDID",
        "ECID",
        "DEVICE_SERIAL",
        "IMEI",
        "IMEI2",
        "MEID",
        "MLB_SERIAL",
        "WIFI_ADDRESS",
        "BLUETOOTH_ADDRESS",
        "ETHERNET_ADDRESS",
    )
}

REPLACEMENTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"C:\\Users\\Xe0n0\\Downloads\\Compressed\\skip reaserch", re.I), "<workspace>"),
    (re.compile(r"C:/Users/Xe0n0/Downloads/Compressed/skip reaserch", re.I), "<workspace>"),
    (re.compile(r"D:\\Pentesting\\rea\\tmp\\opencode", re.I), "<analysis-cache>"),
    (re.compile(r"D:\\Pentesting\\ghidra_12\.1\.4_PUBLIC", re.I), "<ghidra>"),
    (re.compile(r"D:\\ios27", re.I), "<ipsw-cache>"),
    (re.compile(r"192\.168\.8\."), "192.0.2."),
    (re.compile(r"[\w.*…-]+@icloud\.com"), "<owner-apple-id>"),
    (re.compile(r"Xe0n0", re.I), "<user>"),
    (re.compile(r"skip reaserch", re.I), "workspace"),
]
REPLACEMENTS.extend(
    (re.compile(re.escape(value)), f"<{key}>")
    for key, value in DEVICE_LITERALS.items()
    if value
)

FORBIDDEN = [
    "00008101", "@icloud", "192.168.", "C:\\Users", "D:\\Pentesting", "Xe0n0",
]
FORBIDDEN.extend(v for v in DEVICE_LITERALS.values() if v)


def main() -> int:
    TARGET.mkdir(parents=True, exist_ok=True)
    (TARGET / "docs").mkdir(exist_ok=True)
    copied = 0
    for src, dst in SOURCES:
        if not src.exists():
            print(f"[!] missing {src}")
            continue
        text = src.read_text(encoding="utf-8", errors="replace")
        for pattern, repl in REPLACEMENTS:
            text = pattern.sub(repl, text)
        dst.parent.mkdir(exist_ok=True)
        dst.write_text(text, encoding="utf-8")
        copied += 1
        print(f"[+] {src.relative_to(WORKSPACE)} -> {dst.relative_to(TARGET)}")

    # Check every copied file, not just *.md: a non-markdown source added later
    # must not slip past the verification step.
    hits = []
    for path in TARGET.rglob("*"):
        if not path.is_file():
            continue
        try:
            body = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for token in FORBIDDEN:
            if token.lower() in body.lower():
                hits.append((path.relative_to(TARGET), token))
    print(f"\n[*] copied {copied} documents")
    if hits:
        print("[!] identifier check failed:")
        for path, token in hits:
            print(f"    {path}: {token}")
        return 1
    print("[*] identifier check clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
