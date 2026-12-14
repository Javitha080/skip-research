import os
import struct

import lzfse

# pbze container: 'pbze' magic, header, then LZFSE blocks (bvx1/bvx2/bvx$)
# Header observed: 70627a65 00000000 | 00400000 00000000 | 00400000 00000000 | 00214a81 | 62767832 ...
mp = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis\rootfs_mtree.bin'
out = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis\mtree_decoded.bin'

data = open(mp, 'rb').read()
print('total', len(data), 'magic', data[:4])
bs1, bs2 = struct.unpack('<QQ', data[8:24])
print('field8=%d field16=%d' % (bs1, bs2))

# Strategy: find every bvx magic and decompress from there using block header fields.
# LZFSE compressed block header (LE): magic(4) n_raw_bytes(4) n_payload_bytes(4) n_payload_literals(4) n_payload_matches(4)
positions = []
i = 0
while True:
    i = data.find(b'bvx', i)
    if i < 0:
        break
    positions.append(i)
    i += 1
print('bvx markers:', len(positions), 'first 5:', positions[:5])

decoded = bytearray()
cursor = 0
blocks = 0
errors = 0
for pos in positions:
    if pos < cursor:
        continue
    mag = data[pos:pos + 4]
    if mag in (b'bvx1', b'bvx2'):
        try:
            n_raw, n_pay = struct.unpack('<II', data[pos + 4:pos + 12])
        except struct.error:
            continue
        end = pos + 20 + n_pay
        if end > len(data) or n_raw > 16 * 1024 * 1024:
            continue
        chunk = data[pos:end]
        try:
            if mag == b'bvx1':
                dec = chunk[20:]  # raw block
                # bvx1: payload is raw n_raw_bytes
                dec = dec[:n_raw]
            else:
                dec = lzfse.decompress(chunk)
            if len(dec) != n_raw:
                # lzfse python may handle differently; accept if plausible
                pass
            decoded += dec
            cursor = end
            blocks += 1
        except Exception as e:
            errors += 1
            if errors < 5:
                print('block fail @%d %s: %s' % (pos, mag, e))
    elif mag == b'bvx$':
        # end marker: 8 bytes? skip past
        cursor = pos + 8
print('decoded blocks:', blocks, 'errors:', errors, 'decoded size:', len(decoded))
if decoded:
    open(out, 'wb').write(decoded)
    head = bytes(decoded[:200])
    print('head:', head[:120])
    print('ascii:', ''.join(chr(c) if 32 <= c < 127 else '.' for c in head[:200]))
