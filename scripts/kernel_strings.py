import os
import re

# Strings scan of decompressed kernelcache for trust/activation/verification evidence
outdir = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis'
k = os.path.join(outdir, 'kernelcache_release.bin')
data = open(k, 'rb').read()
print('kernelcache size', len(data))

strings = re.findall(rb'[\x20-\x7e]{6,}', data)
print('num strings', len(strings))

patterns = [
    rb'albert', rb'activation', rb'Activation', rb'mobileactivation',
    rb'lockdown', rb'Lockdown', rb'amfi', rb'AMFI', rb'trustcache',
    rb'TrustCache', rb'img4', rb'IMG4', rb'AppleRootCA', rb'Apple Root',
    rb'serverdyld', rb'CDHash', rb'csflags', rb'SSV', rb'sealed',
    rb'get-task-allow', rb'entitle', rb'prohibit', rb'fairplay',
    rb'FairPlay', rb'icloud', rb'iCloud', rb'findmy', rb'FindMy',
    rb'paired', rb'Pairing', rb'ticket', rb'Ticket',
]
hits = {}
for p in patterns:
    c = len(re.findall(p, data))
    if c:
        hits[p.decode()] = c
print('hits:', hits)

# print context strings around activation-related matches
def ctx_strings(term, n=8):
    out = []
    for m in re.finditer(re.escape(term), data):
        s = max(0, m.start() - 120)
        e = min(len(data), m.end() + 120)
        seg = data[s:e]
        ss = re.findall(rb'[\x20-\x7e]{5,}', seg)
        out.append(b' | '.join(ss).decode('latin1'))
        if len(out) >= n:
            break
    return out

for term in [b'albert', b'mobileactivation', b'ActivationLock', b'trustcache', b'Ticket']:
    print('=== ctx %s ===' % term.decode())
    for line in ctx_strings(term):
        print('   ', line[:300])
