import hashlib
import os
import re

from cryptography import x509
from cryptography.hazmat.primitives import serialization

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
OUT = os.path.join(WD, 'analysis', 'certs')
os.makedirs(OUT, exist_ok=True)

TARGETS = [
    ('kernelcache_release', os.path.join(WD, 'analysis', 'kernelcache_release.bin')),
    ('kernelcache_research', os.path.join(WD, 'analysis', 'kernelcache_research.bin')),
    ('iboot', os.path.join(WD, 'analysis', 'iboot.bin')),
    ('ibec', os.path.join(WD, 'analysis', 'ibec.bin')),
    ('llb', os.path.join(WD, 'analysis', 'llb.bin')),
    ('ibss', os.path.join(WD, 'analysis', 'ibss.bin')),
    ('restore_ramdisk', os.path.join(WD, 'analysis', 'restore_ramdisk.bin')),
    ('update_ramdisk', os.path.join(WD, 'analysis', 'update_ramdisk.bin')),
    ('cryptex_appos', r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore\141-08824-252.dmg'),
    ('sep_firmware', os.path.join(WD, 'analysis', 'sep.bin')),
]

PEM_RE = re.compile(rb'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', re.S)
PUB_RE = re.compile(rb'-----BEGIN (?:PUBLIC KEY|RSA PUBLIC KEY|EC PUBLIC KEY)-----.*?-----END (?:PUBLIC KEY|RSA PUBLIC KEY|EC PUBLIC KEY)-----', re.S)


def find_der(data):
    out = []
    i = 0
    n = len(data)
    while True:
        i = data.find(b'\x30\x82', i)
        if i < 0 or i + 6 > n:
            break
        if data[i + 4] != 0x30:
            i += 1
            continue
        L = (data[i + 2] << 8) | data[i + 3]
        if L < 200 or L > 12000 or i + 4 + L > n:
            i += 1
            continue
        blob = data[i:i + 4 + L]
        try:
            cert = x509.load_der_x509_certificate(blob)
            out.append((i, blob, cert))
            i += 4 + L
            continue
        except Exception:
            i += 1
    return out


def summarize(cert):
    subj = cert.subject.rfc4514_string()
    iss = cert.issuer.rfc4514_string()
    try:
        nb = cert.not_valid_before_utc.date().isoformat()
        na = cert.not_valid_after_utc.date().isoformat()
    except Exception:
        nb = str(cert.not_valid_before)
        na = str(cert.not_valid_after)
    fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    return subj, iss, nb, na, fp


seen = {}
report = []

for name, path in TARGETS:
    if not os.path.exists(path):
        print('MISSING', name, path)
        continue
    sz = os.path.getsize(path)
    with open(path, 'rb') as f:
        data = f.read()
    print('\n=== %s (%d bytes) ===' % (name, sz))

    # PEM blocks
    for m in PEM_RE.finditer(data):
        try:
            cert = x509.load_pem_x509_certificate(m.group())
            fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
            src = 'PEM@%d' % m.start()
            if fp not in seen:
                seen[fp] = (name, src, cert)
                open(os.path.join(OUT, '%s_%s.der' % (name, fp[:12])), 'wb').write(
                    cert.public_bytes(serialization.Encoding.DER))
            report.append((name, src, cert, 'PEM'))
        except Exception as e:
            print('  PEM parse fail @%d: %s' % (m.start(), e))

    # PEM public keys
    for m in PUB_RE.finditer(m.group() if False else data):
        pass
    for m in PUB_RE.finditer(data):
        try:
            pk = serialization.load_pem_public_key(m.group())
            der = pk.public_bytes(serialization.Encoding.DER,
                                  serialization.PublicFormat.SubjectPublicKeyInfo)
            fp = hashlib.sha256(der).hexdigest()
            print('  PUBLIC KEY @%d sha256=%s type=%s' % (m.start(), fp[:16], type(pk).__name__))
            open(os.path.join(OUT, 'pubkey_%s_%s.der' % (name, fp[:12])), 'wb').write(der)
        except Exception as e:
            print('  pubkey parse fail @%d: %s' % (m.start(), e))

    # DER certs
    certs = find_der(data)
    print('  DER certs found: %d' % len(certs))
    for off, blob, cert in certs:
        subj, iss, nb, na, fp = summarize(cert)
        key = (fp, off)
        if fp not in seen:
            seen[fp] = (name, 'DER@%d' % off, cert)
            open(os.path.join(OUT, '%s_%s.der' % (name, fp[:12])), 'wb').write(blob)
        report.append((name, 'DER@%d' % off, cert, 'DER'))

print('\n\n' + '=' * 70)
print('UNIQUE CERTIFICATES: %d' % len(set(hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest() for _, _, c, _ in report)))
print('=' * 70)
by_fp = {}
for name, src, cert, kind in report:
    fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    by_fp.setdefault(fp, {'cert': cert, 'where': []})
    by_fp[fp]['where'].append('%s:%s' % (name, src))

for fp, info in sorted(by_fp.items(), key=lambda kv: kv[1]['cert'].subject.rfc4514_string()):
    c = info['cert']
    subj, iss, nb, na, _ = summarize(c)
    print('\nSHA256 : %s' % fp)
    print('Subject: %s' % subj)
    print('Issuer : %s' % iss)
    print('Valid  : %s .. %s' % (nb, na))
    try:
        print('Key    : %s %d-bit' % (c.public_key_algorithm().name if hasattr(c, 'public_key_algorithm') else '?',
                                      c.public_key().key_size))
    except Exception:
        try:
            print('Key    : %s %d-bit' % (type(c.public_key()).__name__, c.public_key().key_size))
        except Exception:
            pass
    print('Found  : %s' % ', '.join(sorted(set(info['where']))))

# machine readable
with open(os.path.join(OUT, 'INDEX.txt'), 'w') as f:
    for fp, info in by_fp.items():
        c = info['cert']
        subj, iss, nb, na, _ = summarize(c)
        f.write('%s\n  subject=%s\n  issuer=%s\n  valid=%s..%s\n  where=%s\n' % (
            fp, subj, iss, nb, na, ','.join(sorted(set(info['where'])))))
print('\nsaved to', OUT)
