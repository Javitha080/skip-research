import re

LISTING = r"analysis\rootfs_listing.txt"
# every top-level executable-ish entry in /usr/libexec and every "Support/" daemon
rx = re.compile(r'^- /usr/libexec/[^ ]+ size=\d+')
rx2 = re.compile(r'^- /[^ ]*/Support/[^ ]+ size=\d+')
with open(LISTING, encoding='utf-8', errors='replace') as f:
    for line in f:
        if rx.search(line) or rx2.search(line):
            print(line.rstrip())
