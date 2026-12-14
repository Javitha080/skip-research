import binascii
import struct

# Full AEA TLV walk: keys are cstrings; values are cstrings OR u32le-len + bytes.
base = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'

for fname in ['141-10105-224.dmg.aea', '141-08646-234.dmg.aea']:
    f = open(base + '\\' + fname, 'rb')
    hdr = f.read(8192)
    print('=' * 20, fname, '=' * 20)
    ver, flags, ctxlen = struct.unpack('<III', hdr[4:16])
    print('ver=%d flags=%s ctxlen=%d' % (ver, hex(flags), ctxlen))
    off = 16
    # walk TLVs until we hit a region that doesn't look like 'com.apple.' key
    while off < 4096:
        if not hdr[off:off + 9] == b'com.apple.':
            # maybe payload marker
            print('non-TLV at %d: %s' % (off, binascii.hexlify(hdr[off:off + 32]).decode()))
            print('  ascii:', ''.join(chr(c) if 32 <= c < 127 else '.' for c in hdr[off:off + 64]))
            break
        z = hdr.find(b'\x00', off)
        key = hdr[off:z].decode('latin1')
        vstart = z + 1
        # decide value type: cstring if printable run ends with NUL before binary; else u32le len
        # heuristic: if next 4 bytes as u32le are a plausible length (<=4096) AND byte at vstart isn't printable-start of json/text? use both checks:
        ln = struct.unpack('<I', hdr[vstart:vstart + 4])[0]
        # peek cstring
        z2 = hdr.find(b'\x00', vstart)
        cstr = hdr[vstart:z2] if 0 <= z2 - vstart < 512 else b''
        is_text = bool(cstr) and all(32 <= c < 127 for c in cstr) and (z2 - vstart) < 400
        # 'saksKey' value is JSON text (printable) -> cstring; auth-data is base64 text too (printable)
        # but auth-data was u32-prefixed earlier... it was base64 then tail binary. Actually tail after b64 was \x9b\x03\x00\x00 = u32 0x39b=923? that was len of NEXT value (saksKey len 923? no)
        # Simpler rule used empirically before: url -> cstring; auth-data -> u32le + bytes.
        if key.endswith('url'):
            print('%s = %r' % (key, cstr.decode('latin1')))
            off = z2 + 1
        else:
            # u32 length prefixed
            ln = struct.unpack('<I', hdr[vstart:vstart + 4])[0]
            if ln > 8192:
                # maybe cstring instead
                print('%s = cstring %r' % (key, cstr[:120].decode('latin1')))
                off = z2 + 1
            else:
                val = hdr[vstart + 4:vstart + 4 + ln]
                printable = all(32 <= c < 127 for c in val[:min(64, len(val))])
                print('%s len=%d printable=%s' % (key, ln, printable))
                if printable:
                    print('   value:', val[:400].decode('latin1'))
                else:
                    print('   head:', binascii.hexlify(val[:32]).decode())
                off = vstart + 4 + ln
    # after TLVs: what's next?
    print('after TLVs @%d:' % off, binascii.hexlify(hdr[off:off + 48]).decode())
    print('  ascii:', ''.join(chr(c) if 32 <= c < 127 else '.' for c in hdr[off:off + 96]))
