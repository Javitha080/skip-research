import re

mp = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis\mtree_decoded.bin'

# Extract the '# ./Applications/Setup.app' section: from that header to the next '# ./' header
start_needle = b'# ./Applications/Setup.app\n'
with open(mp, 'rb') as f:
    # find offset of the header
    prev = b''
    off = 0
    start = -1
    while True:
        ch = f.read(32 * 1024 * 1024)
        if not ch:
            break
        data = prev + ch
        base = off - len(prev)
        i = data.find(start_needle)
        if i >= 0:
            start = base + i
            break
        prev = data[-512:]
        off += len(ch)
print('Setup.app section starts at', start)

if start >= 0:
    with open(mp, 'rb') as f:
        f.seek(start)
        chunk = f.read(4 * 1024 * 1024)
    # next top-level './' header (i.e. '# ./' with a path not under Applications/Setup.app)
    nxt = -1
    for m in re.finditer(rb'# \./[A-Za-z]', chunk[len(start_needle):]):
        nxt = m.start() + len(start_needle)
        break
    sec = chunk[:nxt] if nxt > 0 else chunk[:200000]
    print('section length', len(sec))
    # list unique path headers in section
    paths = re.findall(rb'# (\./Applications/Setup\.app[^\s\\]{0,200})', sec)
    uniq = []
    for p in paths:
        d = p.decode('latin1', 'replace')
        if d not in uniq:
            uniq.append(d)
    print('unique Setup.app subpaths:', len(uniq))
    for d in uniq[:60]:
        print('   ', d)

    # list bare filenames (entries) in section
    names = re.findall(rb'\n\s{2,}([A-Za-z0-9_\-\.]{3,60})\s', sec)
    un = []
    for n in names:
        s = n.decode('latin1', 'replace')
        if s not in un:
            un.append(s)
    print()
    print('Setup.app entries:', len(un))
    print(un[:80])

# also: list ./usr/libexec entries containing activation/lockdown keywords
print()
print('=== libexec activation-related ===')
# find '# ./usr/libexec' section
start_needle = b'# ./usr/libexec\n'
with open(mp, 'rb') as f:
    prev = b''
    off = 0
    start = -1
    while True:
        ch = f.read(32 * 1024 * 1024)
        if not ch:
            break
        data = prev + ch
        base = off - len(prev)
        i = data.find(start_needle)
        if i >= 0:
            start = base + i
            break
        prev = data[-512:]
        off += len(ch)
print('libexec section at', start)
if start >= 0:
    with open(mp, 'rb') as f:
        f.seek(start)
        sec = f.read(8 * 1024 * 1024)
    nxt = sec.find(b'# ./usr/s', 10)
    sec = sec[:nxt] if nxt > 0 else sec
    kw = re.compile(rb'(activat|lockdown|pair|fairplay|restored|asr|fdr|ticket|attest)', re.I)
    names = re.findall(rb'\n\s{2,}([A-Za-z0-9_\-\.]{3,60})\s', sec)
    hits = sorted(set(n.decode('latin1') for n in names if kw.search(n)))
    print('libexec activation-related entries:', hits)
