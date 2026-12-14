import re, sys, collections

LISTING = r"analysis\rootfs_listing.txt"

def dump(prefix, maxlines=400, only_files=True, glob=None):
    n = 0
    with open(LISTING, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if not (line.startswith("d ") or line.startswith("- ")):
                continue
            body = line[2:].split(" size=")[0].strip()
            if not body.startswith(prefix):
                continue
            if only_files and not line.startswith("- "):
                continue
            if glob and glob not in body:
                continue
            print(line.rstrip())
            n += 1
            if n >= maxlines:
                print(f"... truncated at {maxlines}")
                return
    print(f"({n} entries)")

def main():
    which = sys.argv[1]
    arg = sys.argv[2] if len(sys.argv) > 2 else None
    if which == "prefix":
        dump(arg, int(sys.argv[3]) if len(sys.argv) > 3 else 400,
             only_files=(sys.argv[4] != "all") if len(sys.argv) > 4 else True)
    elif which == "grep":
        pat = re.compile(arg)
        n = 0
        with open(LISTING, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("- ") and pat.search(line):
                    print(line.rstrip()); n += 1
        print(f"({n})")

main()
