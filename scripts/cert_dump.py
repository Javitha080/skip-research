"""Extract embedded PEM certificates and trust/verification strings from binaries.

Usage: python cert_dump.py <binary> [<binary> ...] [--outdir DIR]
"""
import argparse
import os
import re
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

PEM_RE = re.compile(rb'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', re.S)
PRINT = re.compile(rb'[\x20-\x7e]{5,}')
VERIFY = re.compile(
    rb'(?:verif|validat|signature|signed by|trust|anchor|chain|nonce|digest|'
    rb'hash|attest|certificate|pkcs|cms|cmsverify|SecTrust|SecKey|SecCertificate|'
    rb'require.*cert|policy|x509|CRL|OCSP)', re.I)
SKIP = re.compile(
    rb'(?:X509v3 |Signature Algorithm|Subject:|Issuer:|Not |Digital Signature|'
    rb'Authority Key|Basic Constraints|Key Usage|Subject Key|CRL Distribution|'
    rb'-----BEGIN|-----END|\[TEST\])')


def dump_certs(data, path, outdir):
    found = []
    for i, m in enumerate(PEM_RE.finditer(data)):
        pem = m.group()
        try:
            cert = x509.load_pem_x509_certificate(pem)
        except Exception as e:
            print('  cert[%d] parse error: %s' % (i, e))
            continue
        subj = cert.subject.rfc4514_string()
        iss = cert.issuer.rfc4514_string()
        fp = cert.fingerprint(hashes.SHA256())
        outp = os.path.join(outdir, '%s_cert%02d_%s.der' % (
            os.path.basename(path), i, fp.hex()[:12]))
        with open(outp, 'wb') as f:
            f.write(cert.public_bytes(serialization.Encoding.DER))
        with open(outp + '.pem', 'wb') as f:
            f.write(pem + b'\n')
        print('  CERT[%d] offset=%d %s' % (i, m.start(), outp))
        print('        subject = %s' % subj)
        print('        issuer  = %s' % iss)
        print('        valid   = %s .. %s  sha256=%s' % (
            cert.not_valid_before_utc, cert.not_valid_after_utc, fp.hex()))
        found.append((subj, iss))
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('paths', nargs='+')
    ap.add_argument('--outdir', default=r'analysis\extracted_certs')
    ap.add_argument('--strings', action='store_true', help='also print verify strings')
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    for p in args.paths:
        if not os.path.isfile(p):
            print('missing:', p)
            continue
        data = open(p, 'rb').read()
        print('=' * 76)
        print(p, len(data), 'bytes')
        print('-- embedded PEM certificates --')
        dump_certs(data, p, args.outdir)

        if args.strings:
            seen = set()
            hits = []
            for m in PRINT.finditer(data):
                s = m.group()
                if len(s) > 300 or not VERIFY.search(s) or SKIP.search(s):
                    continue
                if s in seen:
                    continue
                seen.add(s)
                hits.append(s.decode('latin1'))
            print('-- verify/trust strings (%d) --' % len(hits))
            for h in sorted(hits):
                print('   ', h)


if __name__ == '__main__':
    sys.exit(main())
