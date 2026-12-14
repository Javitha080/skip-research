import base64
import binascii

# Precise AEA auth-data extraction for both AEA files
base = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'
outdir = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis'

for fname in ['141-10105-224.dmg.aea', '141-08646-234.dmg.aea']:
    f = open(base + '\\' + fname, 'rb')
    hdr = f.read(4096)
    print('=' * 16, fname)
    # key2 value starts right after 'com.apple.wkms.auth-data\x00'
    k2 = hdr.find(b'com.apple.wkms.auth-data\x00')
    start = k2 + len(b'com.apple.wkms.auth-data\x00')
    # value is base64 until first non-base64 char
    end = start
    b64chars = set(b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=')
    while end < len(hdr) and hdr[end] in b64chars:
        end += 1
    blob = hdr[start:end]
    print('b64 len:', len(blob), 'tail:', repr(hdr[end:end + 32]))
    pad = b'=' * ((4 - len(blob) % 4) % 4)
    try:
        dec = base64.b64decode(blob + pad)
        print('decoded %d bytes' % len(dec))
        print('head hex:', binascii.hexlify(dec[:48]).decode())
        print('head ascii:', ''.join(chr(c) if 32 <= c < 127 else '.' for c in dec[:64]))
        out = outdir + '\\authdata_%s.bin' % fname.split('.')[0]
        open(out, 'wb').write(dec)
        print('saved', out)
        # try ASN.1 parse
        try:
            from asn1 import Decoder
            dec_asn = Decoder()
            dec_asn.start(dec)
            tag, val = dec_asn.read()
            print('ASN.1 top tag:', tag, 'len:', len(val) if isinstance(val, (bytes, bytearray)) else val)
        except Exception as e:
            print('asn1 parse failed:', e)
    except Exception as e:
        print('b64 decode failed:', e)
        print('raw:', binascii.hexlify(blob[:64]).decode())
