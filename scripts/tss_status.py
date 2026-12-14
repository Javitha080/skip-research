import os
import re

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
A = os.path.join(WD, 'analysis')

data = open(os.path.join(A, 'update_ramdisk.bin'), 'rb').read()

# TSS / authinstall status messages are C strings. Grep around the symbols.
print('=' * 72)
print('AMAuthInstall / TSS status strings (context around known symbols)')
print('=' * 72)
for t in [b'AMAuthInstallGetLocalizedStatusString', b'AMAuthInstallApSetParameters',
          b'AMAuthInstallSsoSetAppleConnect', b'TSSK_i', b'StripImg4', b'GetCombined',
          b'Img4DecodeInitManifest', b'libimg4', b'libauthinstall']:
    s = 0
    n = 0
    while n < 3:
        i = data.find(t, s)
        if i < 0:
            break
        seg = data[max(0, i - 250):i + len(t) + 350]
        txt = ''.join(chr(c) if 32 <= c < 127 else '\n' for c in seg)
        lines = [l.strip() for l in txt.split('\n') if len(l.strip()) > 4]
        print('\n[%s @%d]' % (t.decode('latin1'), i))
        for l in lines:
            print('    ', l[:200])
        s = i + 1
        n += 1

# Find status-code strings: patterns like "Unable to ..." near signing/ticket
print('\n' + '=' * 72)
print('ERROR/STATUS MESSAGES mentioning ticket, signing, personaliz, server, image4')
print('=' * 72)
strs = re.findall(rb'[\x20-\x7e]{12,220}', data)
kw = re.compile(r'ticket|signing|personaliz|server|image4|img4|nonce|digest|manifest|server|authorize|ssologin|appleconnect|gssa|tss', re.I)
hits = []
for s in strs:
    t = s.decode('latin1')
    if kw.search(t) and not t.startswith('/System') and 'framework' not in t.lower():
        hits.append(t)
seen = set()
for h in hits:
    if h not in seen:
        seen.add(h)
        print('  ', h[:210])
