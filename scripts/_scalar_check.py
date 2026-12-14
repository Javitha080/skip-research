"""Check where the FCS/AEA private scalar and any PEM PRIVATE KEY markers appear
outside of analysis/fcs_key.pem itself (small files only)."""
import os

from cryptography.hazmat.primitives.serialization import load_pem_private_key

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
A = os.path.join(WD, 'analysis')

k = load_pem_private_key(open(os.path.join(A, 'fcs_key.pem'), 'rb').read(), password=None)
scalar = k.private_numbers().private_value.to_bytes(32, 'big')
print('scanning for FCS private scalar %s' % scalar.hex())

for dp, dn, fn in os.walk(A):
    if 'rootfs_extract' in dp or os.path.join(A, 'maps') in dp:
        continue
    for f in fn:
        p = os.path.join(dp, f)
        if f == 'fcs_key.pem':
            continue
        try:
            if os.path.getsize(p) > 60 * 1024 * 1024:
                continue
            data = open(p, 'rb').read()
        except Exception:
            continue
        if scalar in data:
            print('  scalar FOUND in %s' % p)
        if b'PRIVATE KEY' in data:
            print('  PEM PRIVATE KEY marker in %s' % p)
print('done')
