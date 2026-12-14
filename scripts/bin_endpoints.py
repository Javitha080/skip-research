"""Extract endpoints / trust indicators from extracted rootfs binaries.

Prints, per file:
  - http(s) URLs and apple.com hostnames
  - XPC / MachService names
  - trust & signature related symbols (strings)
  - embedded PEM/DER certificate subjects (via asn1/cryptography where possible)
"""
import argparse
import os
import re
import sys

URL_RE = re.compile(rb'https?://[A-Za-z0-9._~:/?#\[\]@!$&\'()*+,;=%-]{4,300}')
HOST_RE = re.compile(rb'\b(?:[a-z0-9-]+\.)+(?:apple\.com|icloud\.com|itunes\.com|mzstatic\.com)\b', re.I)
PRINT_RE = re.compile(rb'[\x20-\x7e]{6,}')
INTEREST = re.compile(
    rb'(SecTrust|SecCertificate|SecKey|PKCS|X509|certificate|pinned|pinning|'
    rb'attestation|activation|albert|setup.?service|fairplay|nonce|digest|'
    rb'signature|validate|verify|escrow|unlock|bypass|Factory|FDR)', re.I)


def scan(path, max_strings=400000):
    data = open(path, 'rb').read()
    urls, hosts, trust, xpc = set(), set(), set(), set()
    for m in PRINT_RE.finditer(data):
        s = m.group()
        if len(s) > max_strings:
            continue
        for u in URL_RE.findall(s):
            urls.add(u.decode('latin1'))
        for h in HOST_RE.findall(s):
            hosts.add(h.decode('latin1').lower())
        if b'com.apple.' in s and (b'xpc' in s.lower() or b'service' in s.lower() or len(s) < 80):
            if re.fullmatch(rb'[A-Za-z0-9._\-]{4,80}', s):
                xpc.add(s.decode('latin1'))
        if INTEREST.search(s) and len(s) <= 200:
            trust.add(s.decode('latin1'))
    return urls, hosts, trust, xpc, len(data)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('paths', nargs='+')
    ap.add_argument('--top', type=int, default=60)
    args = ap.parse_args()

    all_urls, all_hosts = set(), set()
    for p in args.paths:
        if not os.path.isfile(p):
            print('missing:', p)
            continue
        print('=' * 78)
        print(p, os.path.getsize(p), 'bytes')
        try:
            urls, hosts, trust, xpc, size = scan(p)
        except Exception as e:
            print('  error:', e)
            continue
        all_urls |= urls
        all_hosts |= hosts
        print(' -- URLs (%d) --' % len(urls))
        for u in sorted(urls)[:args.top]:
            print('   ', u)
        print(' -- hosts (%d) --' % len(hosts))
        for h in sorted(hosts):
            print('   ', h)
        print(' -- trust/activation strings (%d, showing %d) --' % (len(trust), min(args.top, len(trust))))
        for s in sorted(trust)[:args.top]:
            print('   ', s)
        print(' -- service names (%d) --' % len(xpc))
        for s in sorted(xpc)[:args.top]:
            print('   ', s)

    print('=' * 78)
    print('UNION hosts:', ' '.join(sorted(all_hosts)))


if __name__ == '__main__':
    main()
