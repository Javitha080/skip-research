"""Cryptographic public-key inventory over all extracted certificate stores.

Walks:
  analysis/extracted_certs/                       (PEM+DER from mobileactivationd/lockdownd)
  analysis/certs/*.der                            (DER embedded in IMG4/kernelcache superblobs)
  analysis/rootfs_extract/System/Library/Lockdown/*.pem

For each certificate emits: subject, issuer, serial, validity, signature algorithm,
public key type/size (RSA modulus hex + bitlength, or EC curve + point), SHA-1/256/384
fingerprints, basicConstraints / keyUsage / SKI / AKI.

Usage: python -u scripts/key_inventory.py [--md OUT.md]
"""
import argparse
import hashlib
import os
import re
import sys
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
A = os.path.join(WD, 'analysis')


def collect():
    items = []  # (group, relpath, cert, der)
    for sub, group in (('extracted_certs', 'extracted_certs'),
                       ('certs', 'ipsw_embedded'),
                       ('rootfs_extract/System/Library/Lockdown', 'lockdown_roots')):
        d = os.path.join(A, sub)
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            p = os.path.join(d, fn)
            if not os.path.isfile(p):
                continue
            low = fn.lower()
            if low.endswith('.txt'):
                continue
            raw = open(p, 'rb').read()
            der = None
            if b'-----BEGIN CERTIFICATE-----' in raw:
                try:
                    der = x509.load_pem_x509_certificate(raw).public_bytes(
                        serialization.Encoding.DER)
                except Exception:
                    # PEM may hold several certs; take first
                    try:
                        from cryptography.hazmat.primitives.serialization import pem
                        blocks = pem.pem_split(raw)
                        for b in blocks:
                            if b.startswith(b'-----BEGIN CERTIFICATE-----'):
                                der = x509.load_pem_x509_certificate(b).public_bytes(
                                    serialization.Encoding.DER)
                                break
                    except Exception:
                        der = None
            if der is None and raw[:1] in (b'\x30',):
                try:
                    c = x509.load_der_x509_certificate(raw)
                    der = c.public_bytes(serialization.Encoding.DER)
                except Exception:
                    der = None
            if der is None:
                print('# unparsed file skipped: %s/%s (%d bytes)' % (group, fn, len(raw)),
                      file=sys.stderr)
                continue
            try:
                c = x509.load_der_x509_certificate(der)
            except Exception as e:
                print('# DER load failed %s/%s: %s' % (group, fn, e), file=sys.stderr)
                continue
            items.append((group, os.path.join(sub, fn), c, der))
    return items


def keyinfo(c):
    pk = c.public_key()
    if isinstance(pk, rsa.RSAPublicKey):
        n = pk.public_numbers().n
        nbytes = (n.bit_length() + 7) // 8
        return ('RSA-%d' % pk.key_size,
                'n=%0*x' % (nbytes * 2, n),
                pk.key_size)
    if isinstance(pk, ec.EllipticCurvePublicKey):
        pn = pk.public_numbers()
        pt = '04%0*x%0*x' % (pk.curve.key_size // 4, pn.x, pk.curve.key_size // 4, pn.y)
        return (pk.curve.name, 'P=%s' % pt, pk.curve.key_size)
    return (type(pk).__name__, '?', 0)


def ext_flags(c):
    out = []
    try:
        bc = c.extensions.get_extension_for_class(x509.BasicConstraints)
        out.append('CA=%s,pathlen=%s' % (bc.value.ca, bc.value.path_length))
    except Exception:
        out.append('BC=absent')
    try:
        ku = c.extensions.get_extension_for_class(x509.KeyUsage)
        f = [n for n in ('digital_signature', 'content_commitment', 'key_encipherment',
                         'data_encipherment', 'key_agreement', 'key_cert_sign', 'crl_sign')
             if getattr(ku.value, n, False)]
        out.append('KU=' + ('/'.join(f) if f else 'none'))
    except Exception:
        out.append('KU=absent')
    try:
        sc = c.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        out.append('SKI=' + sc.value.digest.hex()[:16])
    except Exception:
        out.append('SKI=-')
    try:
        ak = c.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
        out.append('AKI=' + (ak.value.key_identifier.hex()[:16] if ak.value.key_identifier else '-'))
    except Exception:
        out.append('AKI=-')
    return ' '.join(out)


_TESTDEV = re.compile(r'(^|[^a-z])(test|fake|dev|development|local)([^a-z]|$)', re.I)


def is_testdev(s):
    s = s or ''
    if _TESTDEV.search(s):
        return True
    return 'img4 test' in s.lower() or '[test]' in s.lower()


def short(s, n=60):
    return (s[:n - 1] + '~') if len(s) > n else s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--md', default=None)
    ap.add_argument('--now', default='2026-12-11T00:00:00Z')
    args = ap.parse_args()
    now = datetime.strptime(args.now, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)

    items = collect()
    # de-dup by DER hash
    seen = {}
    for g, rel, c, der in items:
        h = hashlib.sha256(der).hexdigest()
        if h in seen:
            seen[h][2].append(rel)
            continue
        seen[h] = [g, c, [rel], der]
    uniq = [(v[0], v[1], v[2], v[3]) for v in seen.values()]
    print('# deduped: %d unique certs from %d files' % (len(uniq), len(items)), file=sys.stderr)

    lines = []
    lines.append('| # | Group | Subject CN | Issuer CN | Serial | NotBefore | NotAfter | SigAlg | Key | Fingerprint SHA-256 | Flags |')
    lines.append('|---|-------|-----------|-----------|--------|-----------|----------|--------|-----|---------------------|-------|')
    rows = []
    for i, (g, c, rels, der) in enumerate(sorted(uniq, key=lambda x: x[1].subject.rfc4514_string())):
        kty, kdesc, kbits = keyinfo(c)
        fp1 = hashlib.sha1(der).hexdigest()
        fp256 = hashlib.sha256(der).hexdigest()
        fp384 = hashlib.sha384(der).hexdigest()
        subj_cn = c.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value \
            if c.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME) else c.subject.rfc4514_string()
        iss_cn = c.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value \
            if c.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME) else c.issuer.rfc4514_string()
        expired = c.not_valid_after_utc < now
        flag = 'EXPIRED ' if expired else ''
        if is_testdev(subj_cn) or is_testdev(c.subject.rfc4514_string()):
            flag += 'TEST/DEV '
        if c.subject == c.issuer:
            flag += 'ROOT '
        lines.append('| %d | %s | %s | %s | %x | %s | %s%s | %s | %s | `%s` | %s |' % (
            i, g, short(subj_cn, 44), short(iss_cn, 40),
            c.serial_number,
            c.not_valid_before_utc.date().isoformat(),
            c.not_valid_after_utc.date().isoformat(),
            ' (EXP)' if expired else '',
            c.signature_algorithm_oid._name if hasattr(c.signature_algorithm_oid, '_name') else c.signature_algorithm_oid.dotted_string,
            kty, fp256, flag.strip()))
        rows.append(dict(group=g, subj=subj_cn, iss=iss_cn, serial=c.serial_number,
                         nb=c.not_valid_before_utc, na=c.not_valid_after_utc,
                         expired=expired, sig=c.signature_algorithm_oid.dotted_string,
                         kty=kty, kdesc=kdesc, kbits=kbits,
                         fp1=fp1, fp256=fp256, fp384=fp384,
                         flags=ext_flags(c), selfsigned=(c.subject == c.issuer),
                         paths=rels))

    out = []
    out.append('# Public key inventory (computed)\n')
    out.append('Generated by `scripts/key_inventory.py` (cryptography 50.0.2). '
               'All values below are computed from the DER bytes on disk, not asserted. '
               'Evaluation date for EXPIRED flag: %s.\n' % args.now)
    out.append('## 1. Certificate table\n')
    out.extend(lines)
    out.append('')

    out.append('## 1b. Key-size distribution (computed)\n')
    hist = {}
    for r in rows:
        hist[r['kty']] = hist.get(r['kty'], 0) + 1
    out.append('| Key type | Count |')
    out.append('|----------|-------|')
    for k in sorted(hist):
        out.append('| %s | %d |' % (k, hist[k]))
    out.append('')

    # full detail block
    out.append('## 2. Per-certificate detail (fingerprints, key material)\n')
    for r in sorted(rows, key=lambda x: x['subj']):
        out.append('### %s\n' % r['subj'])
        out.append('- issuer: %s%s' % (r['iss'], ' (self-signed)' if r['selfsigned'] else ''))
        out.append('- serial: `%x`  valid: %s .. %s%s' % (
            r['serial'], r['nb'].date().isoformat(), r['na'].date().isoformat(),
            ' **EXPIRED**' if r['expired'] else ''))
        out.append('- sigalg OID: `%s`' % r['sig'])
        out.append('- key: **%s**  `%s`' % (r['kty'], r['kdesc']))
        out.append('- SHA-1  : `%s`' % r['fp1'])
        out.append('- SHA-256: `%s`' % r['fp256'])
        out.append('- SHA-384: `%s`' % r['fp384'])
        out.append('- extensions: %s' % r['flags'])
        out.append('- found in: %s' % ', '.join(r['paths']))
        out.append('')

    # grouped summary
    def grp(title, pred, note=''):
        sel = [r for r in rows if pred(r)]
        out.append('## %s (%d)\n' % (title, len(sel)))
        if note:
            out.append(note + '\n')
        if not sel:
            out.append('(none found)\n')
            return
        out.append('| Subject | Key | SigAlg | Validity | Expired | SHA-256 (first 24) |')
        out.append('|---------|-----|--------|----------|---------|--------------------|')
        for r in sorted(sel, key=lambda x: x['subj']):
            out.append('| %s | %s | `%s` | %s..%s | %s | `%s` |' % (
                r['subj'], r['kty'], r['sig'],
                r['nb'].date().isoformat(), r['na'].date().isoformat(),
                'YES' if r['expired'] else 'no', r['fp256'][:24]))
        out.append('')

    def cn(r):
        return (r['subj'] + ' ' + r['iss']).upper()

    grp('Production secure-boot / attestation chain roots',
        lambda r: r['selfsigned'] and any(k in cn(r) for k in
                ('SECURE BOOT ROOT CA', 'APPLE ROOT CA', 'ATTESTATION', 'BASIC ATTESTATION',
                 'AVP SECURE BOOT', 'PROCESS ESCAPE')),
        'Roots that sign real production boot components / attestation certs.')
    grp('UCRT / SEP / BAA / FDR / wireless roots',
        lambda r: r['selfsigned'] and any(k in cn(r) for k in
                ('UCRT', 'WIRELESS', 'DDI', 'EXTRA CONTENT', 'X86')),
        'Special-purpose roots embedded in kernelcache trust store.')
    grp('TEST / development / local anchors (flagged)',
        lambda r: is_testdev(r['subj']) or is_testdev(r['iss']),
        'Non-production anchors. Used for development/test signing; presence in a '
        'trust store does not make them valid for a production SecureBoot-policy device.')
    grp('Pairing / lockdown CAs (rootfs)',
        lambda r: r['group'] == 'lockdown_roots',
        'CAs shipped in /System/Library/Lockdown used for lockdown pairing sessions.')
    grp('Certified-issued (non-self-signed) certificates',
        lambda r: not r['selfsigned'],
        'Leaf/intermediate certs extracted from binaries or IMG4 blobs.')

    md = '\n'.join(out)
    if args.md:
        os.makedirs(os.path.dirname(args.md), exist_ok=True)
        open(args.md, 'w', encoding='utf-8').write(md)
        print('wrote %s (%d bytes)' % (args.md, len(md)), file=sys.stderr)
    else:
        print(md)


if __name__ == '__main__':
    main()
