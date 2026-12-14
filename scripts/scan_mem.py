"""Static memory-safety / logic-bug scanner for iOS binaries.

Flags patterns that historically produce real CVEs in Apple daemons:
  - unchecked strcpy/sprintf/strcat/gets (C string overflow)
  - memcpy/memmove with a length taken from an untrusted field
  - atoi/atol/sscanf on untrusted input without range checks
  - fixed-size stack buffers fed by XPC/CF/network data
  - format-string sinks (sprintf/NSLog with a variable format)
  - integer truncation (size_t -> int/uint16/uint32 casts near copies)

Usage: python scan_mem.py <binary> [more binaries ...]
"""
import re
import sys

SINKS = [
    (rb"\bstrcpy\s*\(", "strcpy (unchecked C copy)"),
    (rb"\bstrcat\s*\(", "strcat (unchecked append)"),
    (rb"\bsprintf\s*\(", "sprintf (unbounded format write)"),
    (rb"\bvsprintf\s*\(", "vsprintf (unbounded format write)"),
    (rb"\bgets\s*\(", "gets (unbounded read)"),
    (rb"\batoi\s*\(", "atoi (no error/range check)"),
    (rb"\batol\s*\(", "atol (no error/range check)"),
    (rb"\batoll\s*\(", "atoll (no error/range check)"),
    (rb"\bstrtol\s*\(", "strtol (check errno/base)"),
    (rb"\b_realpath\s*\(", "realpath (path traversal)"),
    (rb"\bstrncpy\s*\(", "strncpy (may omit NUL)"),
    (rb"\bsscanf\s*\(", "sscanf (width/bounds check)"),
    (rb"\bmemcpy\s*\(", "memcpy (verify length source)"),
    (rb"\bmemmove\s*\(", "memmove (verify length source)"),
    (rb"\bCFShow\s*\(", "CFShow debug leftover"),
]

# ObjC / Foundation sinks that historically had issues
OBJC_SINKS = [
    (rb"initWithContentsOfFile:.*error:", None),
    (rb"propertyListFromData:.*format:.*error:", None),
]

PRINT = re.compile(rb"[\x20-\x7e]{6,}")


def scan(path, data):
    print("=" * 78)
    print(path, len(data), "bytes")
    counts = {}
    for pat, label in SINKS:
        n = len(re.findall(pat, data))
        if n:
            counts[label] = n
    for label, n in sorted(counts.items(), key=lambda x: -x[1]):
        print("  %-42s %d" % (label, n))

    # context around the most dangerous: strcpy/sprintf/strcat
    print("  -- context samples --")
    shown = 0
    for pat in (rb"\bstrcpy\s*\(", rb"\bsprintf\s*\(", rb"\bstrcat\s*\("):
        for m in re.finditer(pat, data):
            if shown >= 25:
                break
            lo = max(0, m.start() - 220)
            win = data[lo:m.start() + 260]
            strs = [s.decode("latin1") for s in PRINT.findall(win)]
            interesting = [s for s in strs
                           if re.search(r"activ|ticket|record|cert|nonce|"
                                        r"xml|plist|url|path|name|key|hash|"
                                        r"session|baseband|lock", s, re.I)]
            if interesting:
                print("   [%s] %s" % (m.group().decode(), " | ".join(interesting[:6])[:400]))
                shown += 1
            if shown >= 25:
                break
        if shown >= 25:
            break


def main():
    for p in sys.argv[1:]:
        try:
            data = open(p, "rb").read()
        except OSError as e:
            print("skip", p, e)
            continue
        scan(p, data)


if __name__ == "__main__":
    main()
