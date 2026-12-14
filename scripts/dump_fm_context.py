"""Dump context around fm-activation-locked in boot chain + kernel, and
compare the four boot binaries for identity."""
import hashlib
import os
import re

PRINT = re.compile(rb"[\x20-\x7e]{4,}")

TARGETS = [
    ("iBoot", r"analysis\iboot.bin", 0x2104C1),
    ("iBEC", r"analysis\ibec.bin", 0x2104C1),
    ("iBSS", r"analysis\ibss.bin", 0x2104C1),
    ("LLB", r"analysis\llb.bin", 0x2104C1),
    ("kernelcache.release", r"analysis\kernelcache_release.bin", 0x0B0B72),
]


def dump_strings(data, start, end, label):
    print("-" * 70)
    print("%s: printable runs in [0x%x, 0x%x]" % (label, start, end))
    for m in PRINT.finditer(data[start:end]):
        print("   0x%08x  %s" % (start + m.start(), m.group().decode("latin1")))


def main():
    print("SHA256 of boot binaries:")
    for label, path, _ in TARGETS[:4]:
        h = hashlib.sha256(open(path, "rb").read()).hexdigest()
        print("  %-8s %s" % (label, h))

    for label, path, off in TARGETS:
        data = open(path, "rb").read()
        dump_strings(data, max(0, off - 0x400), min(len(data), off + 0x400),
                     label)


if __name__ == "__main__":
    main()
