import base64
import binascii
import struct

base = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'
outdir = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis'

for fname in ['141-10105-224.dmg.aea', '141-08646-234.dmg.aea']:
    f = open(base + '\\' + fname, 'rb')
    hdr = f.read(2048)
    print('=' * 20, fname, '=' * 20)
    ver, flags, ctxlen = struct.unpack('<III', hdr[4:16])
    print('ver=%d flags=%s ctxlen=%d' % (ver, hex(flags), ctxlen))
    # empirical: key1 cstring at 16, url (no null? find next key), u32 len, key2 cstring, b64 blob
    z1 = hdr.find(b'\x00', 16)
    k1 = hdr[16:z1].decode()
    # url runs from z1+1 until 'com.apple' of next key
    p = z1 + 1
    k2pos = hdr.find(b'com.apple.wkms.auth-data', p)
    url = hdr[p:k2pos]
    # before k2pos: u32le length
    ln = struct.unpack('<I', hdr[k2pos - 4:k2pos])[0]
    print('k1=%s' % k1)
    print('url=%r' % url)
    print('auth-data len=%d' % ln)
    k2 = hdr[k2pos:hdr.find(b'\x00', k2pos)]
    b64start = hdr.find(b'\x00', k2pos) + 1
    b64blob = hdr[b64start:b64start + ln]
    print('k2=%s b64[:40]=%r' % (k2.decode(), b64start, ) if False else 'k2=%s' % k2.decode())
    dec = base64.b64decode(b64blob)
    out = outdir + '\\authdata_%s.bin' % fname.split('.')[0]
    open(out, 'wb').write(dec)
    print('authdata decoded -> %s (%d bytes) head=%s' % (out, len(dec), binascii.hexlify(dec[:32]).decode()))
    # what follows authdata
    after = b64start + ln
    print('after authdata @%d: %s' % (after, binascii.hexlify(hdr[after:after + 64]).decode()))
    print('ascii:', ''.join(chr(c) if 32 <= c < 127 else '.' for c in hdr[after:after + 128]))
