"""Scan binaries for activation-related URLs / hosts / identifiers.

Prints unique hits for: URLs containing activation|albert|setup|icloud, plus
apple.com hostnames and known service identifiers, with file attribution.
"""
import re
import sys

FILES = [
    r'analysis\kernelcache_release.bin',
    r'analysis\update_ramdisk.bin',
    r'analysis\restore_ramdisk.bin',
    r'analysis\iboot.bin',
    r'analysis\ibec.bin',
]

PRINT = re.compile(rb'[\x20-\x7e]{6,}')
URL = re.compile(rb'https?://[A-Za-z0-9._~:/?#\[\]@!$&\'()*+,;=%-]{4,300}')
HOST = re.compile(rb'\b[a-z0-9][a-z0-9.-]{2,60}\.(?:apple|icloud|itunes|mzstatic)\.com\b', re.I)
INTEREST = re.compile(
    rb'(?:albert|mobileactivation|activationrecord|setup.?service|'
    rb'activation.?lock|icloud\.com/activate|/activate\b|fairplay.*activat|'
    rb'get_activation|ActivationInfo|account\.apple)', re.I)


def main():
    out = {}
    for path in FILES:
        try:
            data = open(path, 'rb').read()
        except OSError as e:
            print('skip %s: %s' % (path, e))
            continue
        urls, hosts, tags = set(), set(), set()
        for m in PRINT.finditer(data):
            s = m.group()
            for u in URL.findall(s):
                ul = u.lower()
                if b'activ' in ul or b'albert' in ul or b'setup' in ul or b'icloud' in ul:
                    urls.add(u.decode('latin1'))
                for h in HOST.findall(s):
                    hosts.add(h.decode('latin1').lower())
            if INTEREST.search(s) and len(s) <= 240:
                tags.add(s.decode('latin1'))
        out[path] = (urls, hosts, tags)

    for path, (urls, hosts, tags) in out.items():
        print('=' * 76)
        print(path)
        print('-- activation-ish URLs (%d) --' % len(urls))
        for u in sorted(urls):
            print('   ', u)
        print('-- apple hosts (%d) --' % len(hosts))
        for h in sorted(hosts):
            print('   ', h)
        print('-- interest strings (%d) --' % len(tags))
        for t in sorted(tags):
            print('   ', t)


if __name__ == '__main__':
    sys.exit(main())
