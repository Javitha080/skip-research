import os
import struct

import lzfse

mp = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis\rootfs_mtree.bin'
out = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis\mtree_decoded.bin'

data = open(mp, 'rb').read()
print('total', len(data))

# Find all bvx$ end-of-stream markers to segment concatenated LZFSE streams.
# Stream = from a bvx1/bvx2 start to bvx$ + 8 bytes.
markers = []
i = 0
while True:
    i = data.find(b'bvx', i)
    if i < 0:
        break
    markers.append((i, data[i:i + 4]))
    i += 4
print('markers:', len(markers))

decoded = bytearray()
n_streams = 0
n_blocks = 0
errors = 0
stream_start = None
for pos, mag in markers:
    if mag in (b'bvx1', b'bvx2'):
        if stream_start is None:
            stream_start = pos
    elif mag == b'bvx$':
        if stream_start is None:
            continue
        end = pos + 8
        chunk = data[stream_start:end]
        try:
            dec = lzfse.decompress(chunk)
            decoded += dec
            n_streams += 1
        except Exception as e:
            errors += 1
            if errors < 5:
                print('stream fail @%d-%d: %s' % (stream_start, end, e))
        stream_start = None

print('streams:', n_streams, 'errors:', errors, 'decoded:', len(decoded))
if decoded:
    open(out, 'wb').write(decoded)
    head = bytes(decoded[:300])
    print('ascii head:', ''.join(chr(c) if 32 <= c < 127 else '.' for c in head))
