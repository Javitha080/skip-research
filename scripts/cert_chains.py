import hashlib
import os
import re

from cryptography import x509
from cryptography.hazmat.primitives import serialization

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
A = os.path.join(WD, 'analysis')
C = os.path.join(A, 'certs')

certs = []
for fn in sorted(os.listdir(C)):
    if not fn.endswith('.der'):
        continue
    p = os.path.join(C, fn)
    try:
        c = x509.load_der_x509_certificate(open(p, 'rb').read())
        certs.append((fn, c))
    except Exception as e:
        print('skip', fn, e)

print('loaded %d cert files' % len(certs))

# build subject->cert and issuer->cert maps
bysub = {}
for fn, c in certs:
    bysub.setdefault(c.subject.rfc4514_string(), []).append((fn, c))

print('\n' + '=' * 72)
print('CERTIFICATE CHAINS (self-signed roots and their children)')
print('=' * 72)
roots = []
children = []
for fn, c in certs:
    if c.subject == c.issuer:
        roots.append((fn, c))
    else:
        children.append((fn, c))

print('\n-- SELF-SIGNED ROOTS (%d) --' % len(roots))
for fn, c in sorted(roots, key=lambda x: x[1].subject.rfc4514_string()):
    try:
        k = c.public_key()
        ksz = k.key_size
        kty = type(k).__name__
    except Exception:
        ksz, kty = '?', '?'
    try:
        fp = hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest()
    except Exception:
        fp = '?'
    print('  %-58s key=%s/%s sha256=%s' % (c.subject.rfc4514_string()[:58], kty, ksz, fp[:24]))

print('\n-- ISSUED (non-self-signed) CERTS (%d) --' % len(children))
for fn, c in sorted(children, key=lambda x: x[1].subject.rfc4514_string()):
    print('  subject=%s' % c.subject.rfc4514_string())
    print('    issuer=%s' % c.issuer.rfc4514_string())
    # find parent
    par = bysub.get(c.issuer.rfc4514_string())
    print('    parent-in-ipsw=%s' % ('YES' if par else 'NO (external root)'))

# Extensions of interest
print('\n' + '=' * 72)
print('KEY USAGES / POLICY OIDS')
print('=' * 72)
for fn, c in sorted(certs, key=lambda x: x[1].subject.rfc4514_string()):
    usages = []
    try:
        bc = c.extensions.get_extension_for_class(x509.BasicConstraints)
        usages.append('CA=%s pathlen=%s' % (bc.value.ca, bc.value.path_length))
    except Exception:
        pass
    try:
        ku = c.extensions.get_extension_for_class(x509.KeyUsage)
        f = []
        for name in ['digital_signature', 'content_commitment', 'key_encipherment',
                     'data_encipherment', 'key_agreement', 'key_cert_sign',
                     'crl_sign']:
            if getattr(ku.value, name, False):
                f.append(name)
        usages.append('KU=' + ','.join(f))
    except Exception:
        pass
    try:
        eku = c.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        usages.append('EKU=' + ','.join(o.dotted_string for o in eku.value))
    except Exception:
        pass
    try:
        sc = c.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        usages.append('SKI=' + sc.value.digest.hex()[:16])
    except Exception:
        pass
    try:
        akid = c.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
        usages.append('AKI=' + (akid.value.key_identifier.hex()[:16] if akid.value.key_identifier else '-'))
    except Exception:
        pass
    print('\n%s' % c.subject.rfc4514_string())
    for u in usages:
        print('    ', u)
