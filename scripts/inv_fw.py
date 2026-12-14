import re, sys, collections

LISTING = r"analysis\rootfs_listing.txt"

def main():
    # Find framework binaries (files directly inside *.framework/)
    pat = re.compile(r"^d (/[^ ]+\.framework)/(\1?)", )
    fw = {}
    with open(LISTING, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if not line.startswith("- "):
                continue
            body = line[2:].split(" size=")[0].strip()
            m = re.match(r"^(/[^ ]+\.framework)/([^/]+)$", body)
            if m:
                fw[m.group(1)] = line.rstrip()
    # filter keywords
    keys = ["Book","Store","iTunes","Media","Purchase","FairPlay","Account","Music","Video","Podcast","AppStore","GameStore"]
    for k in sorted(fw):
        if any(x.lower() in k.lower() for x in keys):
            print(fw[k])
    print(f"(total frameworks with binary: {len(fw)})")

main()
