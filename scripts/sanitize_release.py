"""Build the public tree of skip-active-ios-27 from the private workspace.

Copies only the research documents, rewrites every device identifier and local
path to a placeholder, and verifies that no sensitive token survives.

    python scripts/sanitize_release.py
"""
from __future__ import annotations

import re
import shutil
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

REPLACEMENTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"C:\\Users\\Xe0n0\\Downloads\\Compressed\\skip reaserch", re.I), "<workspace>"),
    (re.compile(r"C:/Users/Xe0n0/Downloads/Compressed/skip reaserch", re.I), "<workspace>"),
    (re.compile(r"D:\\Pentesting\\rea\\tmp\\opencode", re.I), "<analysis-cache>"),
    (re.compile(r"D:\\Pentesting\\ghidra_12\.1\.4_PUBLIC", re.I), "<ghidra>"),
    (re.compile(r"D:\\ios27", re.I), "<ipsw-cache>"),
    (re.compile(r"<DEVICE_UDID>"), "<DEVICE_UDID>"),
    (re.compile(r"<ECID>"), "<ECID>"),
    (re.compile(r"192\.168\.8\."), "192.0.2."),
    (re.compile(r"[\w.*…-]+@icloud\.com"), "<owner-apple-id>"),
    (re.compile(r"Xe0n0", re.I), "<user>"),
    (re.compile(r"skip reaserch", re.I), "workspace"),
]

FORBIDDEN = [
    "00008101", "001A20C201FA001E", "<ECID>", "@icloud",
    "192.168.", "C:\\Users", "D:\\Pentesting", "Xe0n0",
]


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
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(text, encoding="utf-8")
        copied += 1
        print(f"[+] {src.relative_to(WORKSPACE)} -> {dst.relative_to(TARGET)}")

    hits = []
    for path in TARGET.rglob("*.md"):
        body = path.read_text(encoding="utf-8", errors="replace")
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
