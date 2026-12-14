import os
import re

# Extract activation-relevant entries from decoded rootfs mtree
dec_path = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis\mtree_decoded.bin'

terms = [
    b'Setup.app', b'mobileactivation', b'MobileActivation', b'lockdownd',
    b'liblockdown', b'CommCenter', b'MobileGestalt', b'ActivationLock',
    b'com.apple.setupd', b'libFDR', b'FDRSealing', b'BBTicket', b'aautil',
    b'MobileKeyBag', b'pairing', b'Pairing', b'com.apple.mobileactivationd',
    b'Hello', b'Sharing', b'AirDrop', b'FindMy', b'com.apple.icloud',
    b'AuthKit', b'AppleAccount', b'CoreIDV', b'MobileSoftwareUpdate',
]

# stream through file, collect unique path-ish matches with context
hits = {t: [] for t in terms}
CHUNK = 16 * 1024 * 1024
overlap = 256
with open(dec_path, 'rb') as f:
    prev = b''
    while True:
        chunk = f.read(CHUNK)
        if not chunk:
            break
        data = prev + chunk
        for t in terms:
            if len(hits[t]) >= 15:
                continue
            start = 0
            while len(hits[t]) < 15:
                i = data.find(t, start)
                if i < 0:
                    break
                s = max(0, i - 90)
                seg = data[s:i + len(t) + 90]
                txt = ''.join(chr(c) if 32 <= c < 127 else '\n' for c in seg)
                lines = [l.strip() for l in txt.split('\n') if len(l.strip()) > 3]
                hits[t].append(' || '.join(lines[:4])[:260])
                start = i + 1
        prev = data[-overlap:]

for t in terms:
    if hits[t]:
        print('=== %s ===' % t.decode('latin1'))
        seen = set()
        for h in hits[t]:
            if h not in seen:
                print('   ', h)
                seen.add(h)
        print()
