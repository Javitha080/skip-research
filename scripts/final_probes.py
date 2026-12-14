import collections
import math
import os
import re

base = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'
outdir = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis'


def entropy(buf):
    if not buf:
        return 0
    c = collections.Counter(buf)
    n = len(buf)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


# 1. Cryptex1 AppOS 141-08824-252.dmg -- raw APFS, is it plaintext?
p = base + '\\141-08824-252.dmg'
sz = os.path.getsize(p)
print('141-08824-252.dmg size', sz)
f = open(p, 'rb')
for off in [0, 32, 4096, 0x100000, sz // 2, sz - 0x100000]:
    f.seek(off)
    b = f.read(65536)
    print('  off=0x%-9x ent=%.3f head=%s NXSB=%d' % (off, entropy(b), b[:8].hex(), b.find(b'NXSB')))
# scan first 16MB for readable paths / magics
f.seek(0)
scan = f.read(16 * 1024 * 1024)
f.close()
print('  NXSB count in 16MB:', scan.count(b'NXSB'))
print('  bvx count:', scan.count(b'bvx'))
print('  plist count:', scan.count(b'<?xml'))
for term in [b'Setup.app', b'mobileactivation', b'Applications/', b'Info.plist', b'CFBundle']:
    i = scan.find(term)
    print('  %r -> %d' % (term, i))
    if i >= 0:
        seg = scan[max(0, i - 80):i + 120]
        print('      ', ''.join(chr(c) if 32 <= c < 127 else '.' for c in seg))

# also scan APFS volume name region (superblock at 32 has vol name)
print()
print('  APFS superblock ascii:', ''.join(chr(c) if 32 <= c < 127 else '.' for c in scan[32:32+256]))

# 2. restore ramdisk: SSV / root hash / asr verification
print()
print('=== restore ramdisk verification strings ===')
rp = outdir + '\\restore_ramdisk.bin'
terms = [b'root_hash', b'root-hash', b'sealed volume', b'SealedVolume', b'SSV',
         b'asr', b'restored', b'verify', b'Verify', b'trustcache', b'TrustCache',
         b'hash mismatch', b'AppleSecureBoot', b'apticket', b'boot-manifest']
cnt = {t: 0 for t in terms}
smp = {t: [] for t in terms}
CH = 16 * 1024 * 1024
ov = 256
with open(rp, 'rb') as f:
    prev = b''
    while True:
        ch = f.read(CH)
        if not ch:
            break
        data = prev + ch
        for t in terms:
            s = 0
            while True:
                i = data.find(t, s)
                if i < 0:
                    break
                cnt[t] += 1
                if len(smp[t]) < 2:
                    smp[t].append(data[max(0, i - 60):i + len(t) + 60])
                s = i + 1
        prev = data[-ov:]
for t in terms:
    if cnt[t]:
        print('%-22s %d' % (t.decode('latin1'), cnt[t]))
        for s in smp[t]:
            print('      ', ''.join(chr(c) if 32 <= c < 127 else '.' for c in s))

# 3. mtree exact activation binary paths
print()
print('=== mtree: activation binaries (exact paths) ===')
mp = outdir + '\\mtree_decoded.bin'
needles = [
    b'./usr/libexec/mobileactivationd',
    b'./usr/libexec/lockdownd',
    b'./Applications/Setup.app/Setup',
    b'./System/Library/PrivateFrameworks/MobileActivation.framework/MobileActivation',
    b'./usr/libexec/restored',
    b'./usr/sbin/asr',
    b'./System/Library/PrivateFrameworks/MobileActivation.framework',
    b'./usr/libexec/fairplayd',
    b'./System/Library/PrivateFrameworks/AuthKit.framework',
    b'./usr/libexec/otpd',
    b'./System/Library/PrivateFrameworks/CoreIDV.framework',
]
found = {n: [] for n in needles}
with open(mp, 'rb') as f:
    prev = b''
    while True:
        ch = f.read(32 * 1024 * 1024)
        if not ch:
            break
        data = prev + ch
        for n in needles:
            if len(found[n]) >= 4:
                continue
            s = 0
            while len(found[n]) < 4:
                i = data.find(n, s)
                if i < 0:
                    break
                seg = data[max(0, i - 40):i + len(n) + 120]
                txt = ''.join(chr(c) if 32 <= c < 127 else '\n' for c in seg)
                lines = [l.strip() for l in txt.split('\n') if len(l.strip()) > 3]
                found[n].append(' || '.join(lines[:4])[:260])
                s = i + 1
        prev = data[-512:]
for n in needles:
    print('%-70s %s' % (n.decode('latin1'), 'FOUND' if found[n] else '-'))
    seen = set()
    for h in found[n]:
        if h not in seen:
            print('     ', h)
            seen.add(h)
