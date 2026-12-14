import os
import re

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
A = os.path.join(WD, 'analysis')

data = open(os.path.join(A, 'kernelcache_release.bin'), 'rb').read()

# How does iOS validate the activation record / prove genuineness to servers?
# Look for the mobileactivationd context, UCRT/attestation, and the
# trust-policy strings the kernel exposes.
print('=' * 72)
print('KERNEL: mobileactivationd / activation validation context')
print('=' * 72)
for t in [b'mobileactivationd', b'com.apple.mobileactivationd',
          b'MobileActivation', b'activation']:
    s = 0
    n = 0
    while n < 5:
        i = data.find(t, s)
        if i < 0:
            break
        seg = data[max(0, i - 200):i + len(t) + 200]
        txt = ''.join(chr(c) if 32 <= c < 127 else '\n' for c in seg)
        lines = [l.strip() for l in txt.split('\n') if len(l.strip()) > 4]
        print('\n[%s @%d]' % (t.decode('latin1'), i))
        for l in lines[:14]:
            print('    ', l[:190])
        s = i + 1
        n += 1

print('\n' + '=' * 72)
print('KERNEL: attestation / UCRT / genuine-device proof strings')
print('=' * 72)
strs = re.findall(rb'[\x20-\x7e]{10,200}', data)
kw = re.compile(r'attestation|ucrt|genuine|certified|provision|fairplay.*cert|device.?identity|session.?ticket|signed.?object|verify.?signature|trust.?root', re.I)
seen = set()
for s in strs:
    t = s.decode('latin1')
    if kw.search(t) and t not in seen:
        seen.add(t)
        print('  ', t[:195])

print('\n' + '=' * 72)
print('KERNEL: AMFI / trust policy strings')
print('=' * 72)
kw2 = re.compile(r'amfi|trustcache|cdhash|code.?sign|hardened.?runtime|get-task-allow|platform.?binary', re.I)
seen2 = set()
for s in strs:
    t = s.decode('latin1')
    if kw2.search(t) and t not in seen2 and len(t) < 150:
        seen2.add(t)
        print('  ', t[:150])
