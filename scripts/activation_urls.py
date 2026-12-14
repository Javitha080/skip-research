import os
import re

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
A = os.path.join(WD, 'analysis')

TARGETS = [
    ('kernelcache_release', os.path.join(A, 'kernelcache_release.bin')),
    ('iboot', os.path.join(A, 'iboot.bin')),
    ('ibec', os.path.join(A, 'ibec.bin')),
    ('llb', os.path.join(A, 'llb.bin')),
    ('ibss', os.path.join(A, 'ibss.bin')),
    ('restore_ramdisk', os.path.join(A, 'restore_ramdisk.bin')),
    ('update_ramdisk', os.path.join(A, 'update_ramdisk.bin')),
    ('cryptex_appos', r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore\141-08824-252.dmg'),
]

URL_RE = re.compile(rb'https?://[A-Za-z0-9\.\-_%/:~?=&\+,#@!$\'\(\)\*\[\];]{4,160}')
HOST_RE = re.compile(rb'\b(?:[a-z0-9\-]+\.)*(?:apple\.com|icloud\.com|akadns\.net|apple-cloudkit\.com|itunes\.com)\b', re.I)

# activation-specific terms
TERMS = [b'albert', b'AppleID', b'activation', b'Activation', b'mobileactivation',
         b'lockdown', b'Lockdown', b'shsh', b'SHSH', b'apticket', b'APTicket',
         b'Ticket', b'tss', b'TSS', b'attestation', b'Attestation', b'certifica',
         b'x509', b'X509', b'PKCS', b'CMS', b'nonce', b'Nonce', b'ECID',
         b'getActivationInfo', b'ActivateDevice', b'FairPlay', b'fairplay']

hosts = {}
urls = {}
term_hits = {}

for name, path in TARGETS:
    if not os.path.exists(path):
        print('MISSING', name)
        continue
    with open(path, 'rb') as f:
        data = f.read()
    print('\n=== %s (%d) ===' % (name, len(data)))

    for m in HOST_RE.finditer(data):
        h = m.group().decode('latin1').lower()
        hosts.setdefault(h, set()).add(name)
    for m in URL_RE.finditer(data):
        u = m.group().decode('latin1')
        if 'apple' in u.lower() or 'icloud' in u.lower():
            urls.setdefault(u, set()).add(name)

    for t in TERMS:
        c = data.count(t)
        if c:
            term_hits.setdefault(t.decode('latin1'), []).append((name, c))

    del data

print('\n' + '=' * 70)
print('HOSTNAMES (%d)' % len(hosts))
print('=' * 70)
for h in sorted(hosts):
    print('  %-50s %s' % (h, ','.join(sorted(hosts[h]))))

print('\n' + '=' * 70)
print('APPLE/iCLOUD URLs (%d)' % len(urls))
print('=' * 70)
for u in sorted(urls):
    print('  %s\n      %s' % (u, ','.join(sorted(urls[u]))))

print('\n' + '=' * 70)
print('ACTIVATION/CRYPTO TERM HITS')
print('=' * 70)
for t in sorted(term_hits):
    print('  %-24s %s' % (t, ', '.join('%s:%d' % (n, c) for n, c in term_hits[t])))
