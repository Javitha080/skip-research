import base64
import re

import cryptography
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend

base = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'
outdir = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis'

# 1. auth-data decode: structure of inner blob
for fname in ['141-10105-224.dmg.aea']:
    f = open(base + '\\' + fname, 'rb')
    hdr = f.read(65536)
    f.close()
    off = hdr.find(b'com.apple.wkms.auth-data\x00') + 25
    ln = len(b'Co0DyQ0PMflk25y8oDhr6u+jQaVUS+l5N1mF5+W7wu7FkeFTscu21X5ZWYgJcQAz+GTvOqs')
    # value = base64 until non-b64
    end = off
    b64c = set(b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=')
    while end < len(hdr) and hdr[end] in b64c:
        end += 1
    blob = base64.b64decode(hdr[off:end])
    print('auth-data decoded %d bytes' % len(blob))
    # looks like protobuf: field1 (len-delim) = random salt, then field with inner b64
    print('hex:', blob[:16].hex())
    # find embedded ascii b64 in decoded blob
    inner = re.findall(rb'[A-Za-z0-9+/]{40,}={0,2}', blob)
    print('inner b64 blobs:', len(inner))
    for b in inner:
        print('   len', len(b), b[:60])
        try:
            d2 = base64.b64decode(b)
            print('      decoded %d: %s' % (len(d2), d2[:80]))
            print('      ascii:', ''.join(chr(c) if 32<=c<127 else '.' for c in d2[:160]))
        except Exception as e:
            print('      fail', e)
    open(outdir + '\\authdata_inner.bin', 'wb').write(blob)

    # fcs-response: enc-request + wrapped-key. wrapped-key ~ 60 bytes b64 -> 44 bytes
    i = hdr.find(b'com.apple.wkms.fcs-response\x00')
    print()
    print('fcs-response at 0x%x' % i)

# 2. Does this file contain a plaintext AES key anywhere? (search for common key sizes)
#    Check: is there a second AEA key record further in the header (before 0x900)?
f = open(base + '\\141-10105-224.dmg.aea', 'rb')
hdr = f.read(0x900)
f.close()
# any printable 'key' strings
for m in re.finditer(rb'[\x20-\x7e]{6,}', hdr[0x800:0x900]):
    print('printable@0x%x: %r' % (0x800+m.start(), m.group()))

# 3. rootfs mtree: exact paths for activation components
dec = open(outdir + '\\mtree_decoded.bin', 'rb').read(300000000) if False else None
import os
mp = outdir + '\\mtree_decoded.bin'
print()
print('mtree size', os.path.getsize(mp))

# stream for specific full paths
needles = [
    b'./Applications/Setup.app',
    b'/Applications/Setup.app',
    b'Setup.app/Setup',
    b'mobileactivationd\x00',
    b'./usr/libexec/mobileactivationd',
    b'lockdownd\x00',
    b'./usr/libexec/lockdownd',
    b'AAUtil',
    b'aautil',
    b'MobileActivation.plist',
    b'./System/Library/PrivateFrameworks/MobileActivation.framework',
    b'MobileActivationMigrator',
    b'./usr/libexec/restored',
    b'restored_external',
    b'./usr/sbin/asr',
    b'CommCenter\x00',
    b'./System/Library/Frameworks/CoreTelephony',
]
found = {n: [] for n in needles}
CHUNK = 32*1024*1024
ov = 512
with open(mp, 'rb') as f:
    prev = b''
    while True:
        ch = f.read(CHUNK)
        if not ch:
            break
        data = prev + ch
        for n in needles:
            if len(found[n]) >= 6:
                continue
            s = 0
            while len(found[n]) < 6:
                i = data.find(n, s)
                if i < 0:
                    break
                a = max(0, i-140); b2 = min(len(data), i+len(n)+140)
                seg = data[a:b2]
                txt = ''.join(chr(c) if 32 <= c < 127 else '\n' for c in seg)
                lines = [l.strip() for l in txt.split('\n') if len(l.strip()) > 3]
                found[n].append(' || '.join(lines[:5])[:300])
                s = i + 1
        prev = data[-ov:]

for n in needles:
    if found[n]:
        print('=== %r ===' % n)
        seen = set()
        for h in found[n]:
            if h not in seen:
                print('   ', h)
                seen.add(h)
        print()
