import binascii
import struct

f = open(r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore\141-10105-224.dmg.aea', 'rb')
hdr = f.read(512)
print(binascii.hexlify(hdr[:96]).decode())
magic = hdr[:4]
ver, flags, ctxlen = struct.unpack('>III', hdr[4:16])
print('magic', magic, 'ver', ver, 'flags', hex(flags), 'ctxlen', ctxlen)
ctx = hdr[16:16 + ctxlen]
print('context:', ctx)
off = 16 + ctxlen
print('next 128 bytes:', binascii.hexlify(hdr[off:off + 128]).decode())
print('ascii:', ''.join(chr(c) if 32 <= c < 127 else '.' for c in hdr[off:off + 200]))
