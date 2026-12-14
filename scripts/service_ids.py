import os
import re

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
A = os.path.join(WD, 'analysis')

# Extract the service/XPC names and URL-ish strings around mobileactivation,
# plus the "Attestation" context in kernelcache (attestation = how iOS proves
# genuineness to servers).
targets = {
    'kernelcache': os.path.join(A, 'kernelcache_release.bin'),
    'update_ramdisk': os.path.join(A, 'update_ramdisk.bin'),
    'restore_ramdisk': os.path.join(A, 'restore_ramdisk.bin'),
}

for name, path in targets.items():
    if not os.path.exists(path):
        continue
    data = open(path, 'rb').read()
    print('\n' + '=' * 70)
    print(name)
    print('=' * 70)

    # all com.apple.* service identifiers
    svc = sorted(set(m.group().decode('latin1')
                     for m in re.finditer(rb'com\.apple\.[A-Za-z0-9_\.]{3,70}', data)))
    interesting = [s for s in svc if re.search(
        r'activat|lockdown|tss|ticket|attest|cert|sign|secur|pair|account|id|auth|fairplay|baseband|pairing', s, re.I)]
    print('\n-- interesting service ids (%d of %d) --' % (len(interesting), len(svc)))
    for s in interesting:
        print('   ', s)

    # URL-ish strings
    urls = sorted(set(m.group().decode('latin1')
                      for m in re.finditer(rb'https?://[A-Za-z0-9\.\-_%/:~?=&\+,]{5,120}', data)))
    print('\n-- urls (%d) --' % len(urls))
    for u in urls:
        print('   ', u)
    del data
