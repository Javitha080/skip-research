import re, sys, collections, io

LISTING = r"analysis\rootfs_listing.txt"
KEYS = ["Books","iBooks","StoreKit","iTunes","MediaServices","MobileStore","Purchase",
        "FairPlay","BookDataStore","libibooks","BookFoundation","ManagedBook",
        "AppleAccount","AAAuthentication","MediaPlayer","Account"]

def main():
    pat = re.compile("|".join(KEYS))
    # count only files (lines starting with "- ")
    counts = collections.Counter()
    paths_by_key = collections.defaultdict(list)
    with open(LISTING, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("d ") or line.startswith("- "):
                body = line[2:].split(" size=")[0].strip()
                for k in KEYS:
                    if k in body:
                        counts[k] += 1
                        if len(paths_by_key[k]) < 40:
                            paths_by_key[k].append(line.rstrip())
    for k in KEYS:
        print(f"{k}: {counts[k]}")
    print()
    # Show only top-level interesting dirs: group by first 4 path components
    print("=== grouped dirs (files only) ===")
    grp = collections.Counter()
    with open(LISTING, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("- "):
                body = line[2:].split(" size=")[0].strip()
                if pat.search(body):
                    parts = body.split("/")
                    grp["/".join(parts[:4])] += 1
    for k, v in grp.most_common(80):
        print(f"{v:6d}  {k}")

main()
