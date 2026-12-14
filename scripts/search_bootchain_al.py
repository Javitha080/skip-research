"""Search boot-chain + kernel binaries for Activation-Lock / FindMy markers."""
import re
import sys

PRINT = re.compile(rb"[\x20-\x7e]{5,}")

PATTERNS = [
    rb"fm-activation-locked",
    rb"fm-spkeys",
    rb"fm-spstatus",
    rb"fm-account",
    rb"activationlocked",
    rb"activation-locked",
    rb"ActivationLock",
    rb"activation.?lock",
    rb"FindMy",
    rb"LostMode",
    rb"BrickState",
    rb"persistent",
]

TARGETS = [
    ("kernelcache.release", r"analysis\kernelcache_release.bin"),
    ("kernelcache.research", r"analysis\kernelcache_research.bin"),
    ("iBoot", r"analysis\iboot.bin"),
    ("iBEC", r"analysis\ibec.bin"),
    ("iBSS", r"analysis\ibss.bin"),
    ("LLB", r"analysis\llb.bin"),
    ("SEP", r"analysis\sep.bin"),
]


def main():
    only = sys.argv[1] if len(sys.argv) > 1 else None
    for label, path in TARGETS:
        if only and only.lower() not in label.lower():
            continue
        try:
            data = open(path, "rb").read()
        except OSError as e:
            print("MISSING", path, e)
            continue
        print("=" * 78)
        print("%s (%d bytes)" % (label, len(data)))
        for pat in PATTERNS:
            rx = re.compile(pat, re.I)
            hits = []
            seen = set()
            for m in rx.finditer(data):
                # grab surrounding printable run for context
                s = m.start()
                e = m.end()
                while s > 0 and 0x20 <= data[s - 1] <= 0x7e:
                    s -= 1
                while e < len(data) and 0x20 <= data[e] <= 0x7e:
                    e += 1
                ctx = data[s:e].decode("latin1")
                key = ctx[:160]
                if key in seen:
                    continue
                seen.add(key)
                hits.append((m.start(), ctx[:160]))
            if hits:
                print("  pattern %r : %d hit(s)" % (pat, len(hits)))
                for off, ctx in hits[:12]:
                    print("    0x%08x  %s" % (off, ctx))
                if len(hits) > 12:
                    print("    ... %d more" % (len(hits) - 12))
        sys.stdout.flush()


if __name__ == "__main__":
    main()
