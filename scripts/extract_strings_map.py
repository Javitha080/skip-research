"""Dump printable strings from the three activation-related binaries.

Writes analysis/strings_mobileactivationd.txt, analysis/strings_Setup.txt,
analysis/strings_lockdownd.txt so downstream greps are fast and reproducible.
"""
import os
import re

PRINT = re.compile(rb"[\x20-\x7e]{4,}")

TARGETS = [
    (r"analysis\rootfs_extract\usr\libexec\mobileactivationd",
     r"analysis\strings_mobileactivationd.txt"),
    (r"analysis\rootfs_extract\Applications\Setup.app\Setup",
     r"analysis\strings_Setup.txt"),
    (r"analysis\rootfs_extract\usr\libexec\lockdownd",
     r"analysis\strings_lockdownd.txt"),
]


def dump(src, dst):
    if not os.path.exists(src):
        print("MISSING", src)
        return
    data = open(src, "rb").read()
    seen = set()
    out = []
    for m in PRINT.finditer(data):
        s = m.group().decode("latin1")
        if s in seen:
            continue
        seen.add(s)
        out.append("%08x  %s" % (m.start(), s))
    with open(dst, "w", encoding="utf-8", errors="replace") as f:
        f.write("\n".join(out))
    print("%s -> %s (%d unique strings, %d bytes)"
          % (src, dst, len(out), len(data)))


def main():
    for src, dst in TARGETS:
        dump(src, dst)


if __name__ == "__main__":
    main()
