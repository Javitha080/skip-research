import struct

import lzfse

mp = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis\rootfs_mtree.bin'
dec_path = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis\mtree_decoded.bin'

data = open(mp, 'rb').read()

# 1. marker inventory (first 12 + counts by magic)
markers = []
i = 0
while True:
    i = data.find(b'bvx', i)
    if i < 0:
        break
    markers.append((i, data[i:i + 4].decode('latin1')))
    i += 4
from collections import Counter
print('marker magics:', Counter(m for _, m in markers))
print('first 12 markers:', markers[:12])

# 2. block header at first marker
pos, mag = markers[0]
print('header@28:', data[pos:pos + 40].hex())
n_raw, n_pay, n_lit, n_match = struct.unpack('<IIII', data[pos + 4:pos + 20])
print('LE fields: n_raw=%d n_pay=%d n_lit=%d n_match=%d' % (n_raw, n_pay, n_lit, n_match))

# 3. does decoded output contain the actual mtree text?
d = open(dec_path, 'rb').read()
print('decoded size:', len(d))
for needle in [b'siblingid', b'#mtree', b'Setup.app', b'mobileactivationd', b'type=dir', b'xattrsdigest']:
    idx = d.find(needle)
    print('  %r at %d' % (needle, idx))
    if idx >= 0:
        s = max(0, idx - 60)
        print('     ', ''.join(chr(c) if 32 <= c < 127 else '.' for c in d[s:idx + 100]))
