import re, collections

LISTING = r"analysis\rootfs_listing.txt"

def main():
    # top-level structure of key dirs
    want_prefixes = [
        "/usr/libexec/",
        "/usr/lib/",
        "/System/Library/PrivateFrameworks/",
        "/System/Library/Frameworks/",
        "/Applications/",
        "/private/var/staged_system_apps/",
        "/System/Library/CoreServices/",
        "/Library/",
    ]
    pat = re.compile(r"(Books|iBooks|StoreKit|iTunes|MediaServices|MobileStore|Purchase|FairPlay|BookData|libibooks|BookFoundation|ManagedBook|AppleAccount|AAAuthentication|MediaPlayer|Account|Music|Video|Podcasts|Store)", re.I)
    out = collections.defaultdict(list)
    with open(LISTING, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if not (line.startswith("d ") or line.startswith("- ")):
                continue
            body = line[2:].split(" size=")[0].strip()
            if not pat.search(body):
                continue
            for p in want_prefixes:
                if body.startswith(p):
                    rest = body[len(p):]
                    top = rest.split("/")[0]
                    out[p].append((top, line.rstrip()))
                    break
    for p in want_prefixes:
        if p not in out: continue
        c = collections.Counter(t for t, _ in out[p])
        print(f"### {p}")
        for t, n in c.most_common(60):
            print(f"   {n:5d}  {t}")
        print()

main()
