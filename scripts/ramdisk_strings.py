import os
import re

# Scan restore ramdisk APFS for readable path-like strings mentioning activation components
outdir = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis'
rp = os.path.join(outdir, 'restore_ramdisk.bin')

pat = re.compile(rb'[\x20-\x7e]{8,}')
terms = ['activation', 'Activation', 'restored', 'asr', 'MobileActivation',
         'lockdown', 'CommCenter', 'Baseband', 'bbfw', 'FDR', 'hello',
         'Setup', 'albert', 'icloud', 'iCloud', 'pair', 'tss', 'TSS',
         'Ticket', 'ticket', 'SHSH', 'Personalize']

found = {t: [] for t in terms}
CHUNK = 16 * 1024 * 1024
overlap = 256
with open(rp, 'rb') as f:
    prev = b''
    while True:
        chunk = f.read(CHUNK)
        if not chunk:
            break
        data = prev + chunk
        for s in pat.findall(data):
            for t in terms:
                if t.encode() in s and len(found[t]) < 12:
                    found[t].append(s.decode('latin1')[:220])
        prev = data[-overlap:]

for t in terms:
    if found[t]:
        print('=== %s (%d shown) ===' % (t, len(found[t])))
        seen = set()
        for s in found[t]:
            if s not in seen:
                print('   ', s)
                seen.add(s)
