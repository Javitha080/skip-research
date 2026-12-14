import os
import re

outdir = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis'

# iBoot verification strings
ib = open(os.path.join(outdir, 'iboot.bin'), 'rb').read()
strings = re.findall(rb'[\x20-\x7e]{6,}', ib)
print('iboot strings:', len(strings))
pat = re.compile(rb'img4|IMG4|ticket|Ticket|manifest|Manifest|root cert|RootCert|AppleRoot|verify|Verify|sig|RSA|sha|SHA|nonce|Nonce|GID|UID|boot', re.I)
shown = 0
for s in strings:
    if pat.search(s) and shown < 80:
        print('  ', s.decode('latin1')[:160])
        shown += 1

print()
print('== search specific ==')
for term in [b'APTicket', b'img4', b'Apple Secure Boot', b'root ticket', b'Verified', b'verify', b'shsh', b'SHSH', b'Personalization', b'ECID']:
    c = ib.count(term)
    if c:
        i = ib.find(term)
        seg = ib[max(0, i - 80):i + len(term) + 80]
        print('%s x%d: %s' % (term.decode('latin1'), c, ''.join(chr(x) if 32 <= x < 127 else '.' for x in seg)))
