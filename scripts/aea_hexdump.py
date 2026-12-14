import binascii
import struct

base = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'
fname = '141-10105-224.dmg.aea'
f = open(base + '\\' + fname, 'rb')
hdr = f.read(4096)
f.close()

def hexdump(buf, off0=0, n=None):
    if n:
        buf = buf[:n]
    for i in range(0, len(buf), 16):
        row = buf[i:i+16]
        hx = ' '.join('%02x' % c for c in row)
        asc = ''.join(chr(c) if 32 <= c < 127 else '.' for c in row)
        print('%08x  %-47s  |%s|' % (off0 + i, hx, asc))

print('=== first 0x200 bytes ===')
hexdump(hdr, 0, 0x200)
print()

# locate all interesting markers
for term in [b'AEA1', b'com.apple.wkms.url', b'com.apple.wkms.auth-data',
             b'saksKey', b'"metadata"', b'{"', b'\x00saks']:
    idxs = []
    i = 0
    while True:
        i = hdr.find(term, i)
        if i < 0:
            break
        idxs.append(i)
        i += 1
    print('%r -> %s' % (term, idxs))

print()
print('=== bytes around saksKey ===')
i = hdr.find(b'saksKey')
hexdump(hdr[max(0,i-16):i+80], max(0,i-16))
print()
print('=== full ascii of 0x100-0x400 ===')
seg = hdr[0x100:0x400]
print(''.join(chr(c) if 32 <= c < 127 else ('\n' if c in (10,13) else '.') for c in seg))
