import re

mp = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis\mtree_decoded.bin'

# Find ALL headers under ./Applications/Setup.app across the whole file,
# plus all entry names in those sections.
start_needle = b'# ./Applications/Setup.app'
offsets = []
with open(mp, 'rb') as f:
    prev = b''
    off = 0
    while True:
        ch = f.read(32 * 1024 * 1024)
        if not ch:
            break
        data = prev + ch
        base = off - len(prev)
        s = 0
        while True:
            i = data.find(start_needle, s)
            if i < 0:
                break
            # must be preceded by newline (a real header)
            if i == 0 or data[i-1] == 0x0a:
                offsets.append(base + i)
            s = i + 1
        prev = data[-512:]
        off += len(ch)

print('Setup.app headers:', len(offsets), offsets[:10])

# For each header, read until the next top-level '# ./' header that is NOT
# under Setup.app
paths = set()
entries = set()
with open(mp, 'rb') as f:
    for o in offsets:
        f.seek(o)
        buf = f.read(2 * 1024 * 1024)
        # cut at next header not under Setup.app
        cut = len(buf)
        for m in re.finditer(rb'# \./', buf[len(start_needle):]):
            p = m.start() + len(start_needle)
            # check path
            end = buf.find(b'\n', p)
            line = buf[p:end if end > 0 else p+300]
            if not line.startswith(b'# ./Applications/Setup.app'):
                cut = p
                break
        sec = buf[:cut]
        for m in re.finditer(rb'# (\./Applications/Setup\.app[^\s\\]*)', sec):
            paths.add(m.group(1).decode('latin1', 'replace'))
        for m in re.finditer(rb'\n\s{2,}([A-Za-z0-9_\-\.\+]{2,80})\s', sec):
            entries.add(m.group(1).decode('latin1', 'replace'))

print()
print('unique Setup.app paths (%d):' % len(paths))
for p in sorted(paths):
    print('   ', p)
print()
print('Setup.app entries (%d):' % len(entries))
print(sorted(entries))
