import base64
import json
import os
import struct

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
base = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'
OUT = os.path.join(WD, 'analysis')

AEA = os.path.join(base, '141-10105-224.dmg.aea')
fh = open(AEA, 'rb')
hdr = fh.read(1 << 16)

ctxlen = struct.unpack('<I', hdr[12:16])[0]
print('magic=%r ver=%d flags=%d ctxlen=%d' % (
    hdr[:4], struct.unpack('<I', hdr[4:8])[0],
    struct.unpack('<I', hdr[8:12])[0], ctxlen))
print('context: %r' % hdr[16:16 + ctxlen])

# --- walk TLVs exactly ---
off = 16 + ctxlen
tlvs = []
while off + 8 <= len(hdr):
    ln = struct.unpack('<I', hdr[off:off + 4])[0]
    if ln < 8 or ln > (1 << 20):
        print('stop @0x%0x: bad len 0x%x' % (off, ln))
        break
    z = hdr.find(b'\x00', off + 4)
    key = hdr[off + 4:z].decode('latin1')
    val = hdr[z + 1:off + ln]
    tlvs.append((off, ln, key, val))
    print('TLV @0x%05x len=%-6d key=%-34s val=%d' % (off, ln, key, len(val)))
    off += ln
print('header ends @0x%05x (%d)' % (off, off))

# what's between header end and 0x884?
print('bytes 0x%05x..0x884: %s' % (off, hdr[off:0x884].hex()))
fh.seek(off)
probe = fh.read(0x884 - off + 64)
fh.close()
print('from header end: %s' % probe[:96].hex())

# --- decode TLVs ---
def tlv(name):
    for o, l, k, v in tlvs:
        if k == name:
            return v
    return None

auth = base64.b64decode(tlv('com.apple.wkms.auth-data'))
saks = json.loads(tlv('saksKey'))
fcs = json.loads(tlv('com.apple.wkms.fcs-response'))

# --- minimal protobuf walker ---
def varint(b, i):
    r = 0
    s = 0
    while True:
        c = b[i]
        r |= (c & 0x7f) << s
        i += 1
        s += 7
        if not (c & 0x80):
            return r, i

def pb(b, depth=0, maxd=4):
    i = 0
    out = []
    while i < len(b):
        start = i
        try:
            tag, i = varint(b, i)
        except Exception:
            break
        fn, wt = tag >> 3, tag & 7
        if fn == 0 or fn > 32:
            break
        if wt == 0:
            v, i = varint(b, i)
            out.append((fn, 'varint', v))
            print('%sfield %d varint = %d' % ('  ' * depth, fn, v))
        elif wt == 2:
            l, i = varint(b, i)
            if l < 0 or i + l > len(b):
                break
            v = b[i:i + l]
            i += l
            printable = all(32 <= c < 127 for c in v) and len(v) > 0
            if printable:
                print('%sfield %d bytes[%d] = %r' % ('  ' * depth, fn, l, v))
                out.append((fn, 'str', v))
            else:
                print('%sfield %d bytes[%d] head=%s' % ('  ' * depth, fn, l, v[:24].hex()))
                out.append((fn, 'bytes', v))
                if depth < maxd and l > 2 and v[0] in (0x0a, 0x12, 0x1a, 0x22, 0x28, 0x30):
                    try:
                        pb(v, depth + 1, maxd)
                    except Exception:
                        pass
        elif wt == 5:
            out.append((fn, 'f32', b[i:i + 4])); i += 4
            print('%sfield %d fixed32' % ('  ' * depth, fn))
        elif wt == 1:
            out.append((fn, 'f64', b[i:i + 8])); i += 8
            print('%sfield %d fixed64' % ('  ' * depth, fn))
        else:
            break
    return out

print('\n=== auth-data protobuf ===')
pb(auth)

print('\n=== saksKey inner auth-data protobuf ===')
inner = base64.b64decode(saks['metadata']['auth-data'])
print('inner len %d  equal to outer auth-data: %s' % (len(inner), inner == auth))
pb(inner)

# hex string field
import re
m = re.search(rb'[0-9a-f]{64}', auth)
if m:
    val = bytes.fromhex(m.group().decode())
    open(os.path.join(OUT, 'authdata_field3.bin'), 'wb').write(val)
    print('\nextracted 32-byte value: %s' % val.hex())

print('\nfcs-response keys: %r' % list(fcs.keys()))
print('saks metadata: %r' % saks['metadata'].keys() if isinstance(saks, dict) else saks)
