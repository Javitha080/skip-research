import base64
import binascii
import json
import struct

base = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'
outdir = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis'

for fname in ['141-10105-224.dmg.aea', '141-08646-234.dmg.aea']:
    f = open(base + '\\' + fname, 'rb')
    hdr = f.read(65536)
    f.close()
    print('=' * 24, fname, '=' * 24)
    ver, flags, ctxlen = struct.unpack('<III', hdr[4:16])
    print('version=%d flags=0x%x ctxlen=%d' % (ver, flags, ctxlen))

    # context block: url key + url value, length = ctxlen
    ctx = hdr[16:16 + ctxlen]
    z = ctx.find(b'\x00')
    print('context key  :', ctx[:z].decode('latin1'))
    # value may be followed by a u32; strip trailing 4 bytes if they are a small int
    val = ctx[z + 1:]
    tail = struct.unpack('<I', val[-4:])[0]
    print('context value: %r  (trailing u32=%d)' % (val[:-4].decode('latin1'), tail))

    # TLV list starts at 16+ctxlen... but the first TLV length was found at 0x3c.
    # Empirically the auth-data TLV u32 sits at 0x3c (inside ctx). Re-locate:
    off = hdr.find(b'com.apple.wkms.auth-data\x00')
    tlv_start = off - 4
    print('first TLV length-prefix at 0x%x = %d' % (tlv_start, struct.unpack('<I', hdr[tlv_start:tlv_start+4])[0]))

    pos = tlv_start
    idx = 0
    while pos + 4 < len(hdr):
        ln = struct.unpack('<I', hdr[pos:pos + 4])[0]
        if ln < 8 or ln > 65536:
            print('stop at 0x%x (len=%d)' % (pos, ln))
            break
        body = hdr[pos + 4:pos + ln]
        z = body.find(b'\x00')
        if z < 0 or z > 512:
            print('stop: no key at 0x%x' % pos)
            break
        key = body[:z].decode('latin1')
        value = body[z + 1:]
        printable = all(32 <= c < 127 or c in (9, 10, 13) for c in value)
        print('--- TLV[%d] @0x%x total=%d key=%s vlen=%d printable=%s' % (idx, pos, ln, key, len(value), printable))
        if printable:
            txt = value.decode('latin1')
            print('    value:', txt[:1200])
            if key == 'saksKey':
                try:
                    j = json.loads(txt)
                    out = outdir + '\\sakskey_%s.json' % fname.split('.')[0]
                    open(out, 'w').write(json.dumps(j, indent=2))
                    print('    >> saved', out)
                except Exception as e:
                    print('    json parse fail:', e)
        else:
            print('    head:', binascii.hexlify(value[:32]).decode())
            out = outdir + '\\tlv_%s_%d.bin' % (fname.split('.')[0], idx)
            open(out, 'wb').write(value)
            print('    >> saved', out)
        pos += ln
        idx += 1
        if idx > 12:
            break
    print()
