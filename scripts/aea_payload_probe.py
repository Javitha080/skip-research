import math
import struct
import collections

import lzfse

base = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'
p = base + '\\141-10105-224.dmg.aea'

f = open(p, 'rb')
f.seek(0, 2)
size = f.tell()
print('file size', size)

# tail: look for trailer/index
f.seek(max(0, size - 4096))
tail = f.read()
print('tail last 64 hex:', tail[-64:].hex())
for term in [b'koly', b'AEA1', b'bvx', b'NXSB', b'ILfA', b'ASIF', b'\x00\x00\x00\x00']:
    print('tail has %r: %s at %s' % (term, term in tail, tail.rfind(term)))

# payload start: after TLVs (~0x884)
f.seek(0)
head = f.read(0x1000)
print()
print('bytes at 0x870-0x900:')
seg = head[0x870:0x900]
for i in range(0, len(seg), 16):
    row = seg[i:i+16]
    print('%08x  %s  |%s|' % (0x870+i, ' '.join('%02x'%c for c in row),
          ''.join(chr(c) if 32 <= c < 127 else '.' for c in row)))

# entropy of payload samples
def entropy(buf):
    if not buf:
        return 0
    c = collections.Counter(buf)
    n = len(buf)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

print()
for off in [0x900, 0x1000, 0x100000, 0x1000000, size//2, size-0x100000]:
    f.seek(off)
    buf = f.read(65536)
    e = entropy(buf)
    has_bvx = buf.find(b'bvx')
    has_nxs = buf.find(b'NXSB')
    print('off=0x%-10x entropy=%.3f bvx=%d NXSB=%d head=%s' % (off, e, has_bvx, has_nxs, buf[:8].hex()))

# does payload contain LZFSE blocks? scan first 4MB for bvx
f.seek(0)
scan = f.read(4*1024*1024)
positions = []
i = 0
while True:
    i = scan.find(b'bvx', i)
    if i < 0:
        break
    positions.append((i, scan[i:i+4]))
    i += 4
print()
print('bvx markers in first 4MB:', positions[:10], 'count', len(positions))
print('NXSB in first 4MB:', scan.find(b'NXSB'))
print('koly in first 4MB:', scan.find(b'koly'))
f.close()
