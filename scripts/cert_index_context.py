import os
import re

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
A = os.path.join(WD, 'analysis')

print(open(os.path.join(A, 'certs', 'INDEX.txt')).read())

print('\n' + '=' * 70)
print('CONTEXT: gs.apple.com / APTicket / TSS / Attestation')
print('=' * 70)

TARGETS = [
    ('update_ramdisk', os.path.join(A, 'update_ramdisk.bin')),
    ('restore_ramdisk', os.path.join(A, 'restore_ramdisk.bin')),
    ('kernelcache', os.path.join(A, 'kernelcache_release.bin')),
    ('iboot', os.path.join(A, 'iboot.bin')),
]

TERMS = [b'gs.apple.com', b'APTicket', b'apticket', b'Attestation', b'attestation',
         b'TSS', b'ocsp.apple.com', b'appleconnect', b'requestTicket',
         b'BasebandTicket', b'BBTicket', b'Shsh', b'shsh', b'Personalization',
         b'GetTicket', b'AppleKeyStore', b'auth-session', b'DeviceConfig']

for name, path in TARGETS:
    if not os.path.exists(path):
        continue
    with open(path, 'rb') as f:
        data = f.read()
    print('\n### %s' % name)
    for t in TERMS:
        idxs = []
        s = 0
        while len(idxs) < 4:
            i = data.find(t, s)
            if i < 0:
                break
            idxs.append(i)
            s = i + 1
        if not idxs:
            continue
        print('  %r x%d' % (t, data.count(t)))
        for i in idxs:
            seg = data[max(0, i - 110):i + len(t) + 110]
            txt = ''.join(chr(c) if 32 <= c < 127 else '.' for c in seg)
            print('     ', txt)
    del data
