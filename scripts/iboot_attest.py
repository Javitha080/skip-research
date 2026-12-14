import os
import re

outdir = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis'

ib = open(os.path.join(outdir, 'iboot.bin'), 'rb').read()
strings = [s.decode('latin1') for s in re.findall(rb'[\x20-\x7e]{6,}', ib)]
print('iboot strings:', len(strings))

# filter to verification / policy / boot chain
pat = re.compile(r'verify|manifest|ticket|img4|nonce|root|cert|chain|hash|sha|policy|trust|secure|boot-chain|apticket|ecid|uid|gid|dfu|recovery', re.I)
sel = [s for s in strings if pat.search(s)]
print('filtered:', len(sel))
for s in sel:
    print('  ', s[:180])

print()
print('=== restore ramdisk: attestation / activation flow ===')
rp = os.path.join(outdir, 'restore_ramdisk.bin')
terms = [b'RestoreAttestationMode', b'attestation', b'Attestation', b'albert',
         b'mobileactivation', b'activation-record', b'ActivationRecord',
         b'BasebandActivation', b'BbActivation', b'hello', b'Hello',
         b'FactoryActivation', b'DiagnosticActivation', b'RegularActivation',
         b'getActivationInfo', b'activate', b'Activate']
counts = {t: 0 for t in terms}
samples = {t: [] for t in terms}
CHUNK = 16*1024*1024
ov = 256
with open(rp, 'rb') as f:
    prev = b''
    while True:
        ch = f.read(CHUNK)
        if not ch:
            break
        data = prev + ch
        for t in terms:
            s = 0
            while True:
                i = data.find(t, s)
                if i < 0:
                    break
                counts[t] += 1
                if len(samples[t]) < 3:
                    a = max(0, i-70)
                    samples[t].append(data[a:i+len(t)+70])
                s = i + 1
        prev = data[-ov:]
for t in terms:
    if counts[t]:
        print('%-26s %d' % (t.decode('latin1'), counts[t]))
        for s in samples[t]:
            print('      ', ''.join(chr(c) if 32 <= c < 127 else '.' for c in s))
