import re

mp = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis\mtree_decoded.bin'

# mtree format: '# ./path' header lines followed by entries. Find the header
# preceding each target filename occurrence.
targets = [b'mobileactivationd', b'lockdownd', b'commcenter', b'CommCenter',
           b'Setup.app', b'restored', b'/asr', b'fairplayd',
           b'MobileActivation', b'aautil', b'AAUtil']

# Build an index of '# ./' path headers and their offsets
headers = []
with open(mp, 'rb') as f:
    prev = b''
    off = 0
    while True:
        ch = f.read(32 * 1024 * 1024)
        if not ch:
            break
        data = prev + ch
        base_off = off - len(prev)
        for m in re.finditer(rb'# \./[^\s\\]{3,300}', data):
            headers.append((base_off + m.start(), m.group()))
        prev = data[-512:]
        off += len(ch)

print('path headers found:', len(headers))
print('sample:', [h[1][:60] for h in headers[:5]])

# sort by offset for bisect
import bisect
offs = [h[0] for h in headers]

def path_before(pos):
    i = bisect.bisect_right(offs, pos) - 1
    if i < 0:
        return None
    return headers[i][1].decode('latin1', 'replace')

# find target filename occurrences (the bare filename as an mtree entry)
seen = {}
with open(mp, 'rb') as f:
    prev = b''
    off = 0
    while True:
        ch = f.read(32 * 1024 * 1024)
        if not ch:
            break
        data = prev + ch
        base_off = off - len(prev)
        for t in targets:
            if len(seen.get(t, [])) >= 8:
                continue
            for m in re.finditer(re.escape(t), data):
                pos = base_off + m.start()
                # require it to be an entry: preceded by whitespace/newline
                if data[m.start()-1:m.start()] not in (b' ', b'\n', b'\t', b'\\'):
                    continue
                p = path_before(pos)
                key = (t, p)
                if key in seen.setdefault(t, {}):
                    continue
                seen[t][key] = pos
                if len(seen[t]) >= 8:
                    break
        prev = data[-512:]
        off += len(ch)

for t in targets:
    print()
    print('=== %r ===' % t)
    for (tt, p), pos in list(seen.get(t, {}).items())[:8]:
        print('   @%-12d under %s' % (pos, p))
