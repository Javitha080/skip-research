import base64
import binascii
import struct

base = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'
for fname in ['141-10105-224.dmg.aea', '141-08646-234.dmg.aea']:
    f = open(base + '\\' + fname, 'rb')
    hdr = f.read(4096)
    print('=' * 20, fname, '=' * 20)
    print('magic', hdr[:4])
    ver, flags, ctxlen = struct.unpack('<III', hdr[4:16])
    print('ver=%d flags=%s ctxlen=%d' % (ver, hex(flags), ctxlen))
    off = 16
    # ctx region: TLVs of (cstring key, value) where value is cstring or u32len+bytes
    end = 16 + ctxlen
    while off < end:
        z = hdr.find(b'\x00', off)
        key = hdr[off:z].decode('latin1')
        off = z + 1
        # peek: if next bytes look like printable cstring within region -> cstring value
        z2 = hdr.find(b'\x00', off)
        cand = hdr[off:z2]
        if key == 'com.apple.wkms.auth-data' or not all(32 <= c < 127 for c in cand):
            ln = struct.unpack('<I', hdr[off:off + 4])[0]
            val = hdr[off + 4:off + 4 + ln]
            print('TLV %s len=%d' % (key, ln))
            try:
                dec = base64.b64decode(val)
                print('  b64 decoded %d bytes, head: %s' % (len(dec), binascii.hexlify(dec[:48]).decode()))
                print('  ascii head:', ''.join(chr(c) if 32 <= c < 127 else '.' for c in dec[:64]))
                open(outdir := r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis', 'ab')  # ensure dir
                import os
                os.makedirs(r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis', exist_ok=True)
                open(r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis\aea_authdata_%s.bin' % fname.split('.')[0], 'wb').write(dec)
            except Exception as e:
                print('  b64 err', e, 'raw head:', binascii.hexlify(val[:32]).decode())
            off += 4 + ln
        else:
            print('TLV %s = %s' % (key, cand.decode('latin1')))
            off = z2 + 1
    print('after ctx @%d:' % off, binascii.hexlify(hdr[off:off + 64]).decode())
    # try interpret next as u32s
    if off + 16 <= len(hdr):
        a, b, c, d = struct.unpack('<IIII', hdr[off:off + 16])
        print('as u32le:', hex(a), hex(b), hex(c), hex(d))
