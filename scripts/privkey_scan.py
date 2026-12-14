"""Private-key material search across the decrypted rootfs, IPSW and analysis artifacts.

Looks for:
  1. PEM blocks: -----BEGIN ... PRIVATE KEY-----
  2. DER private keys: PKCS#8 / PKCS#8v2 / PKCS#1 RSA / SEC1 EC, validated by
     cryptography's load_der_private_key (no false positives from mere byte pattern)
  3. Byte-pattern hits for SEP/keybag/symmetric-key markers:
     'sakskey', 'authdata', 'Keybag', 'keybag', 'wrapped', 'kek', 'DEK', 'UKB'
  4. Files whose name suggests key material (*.pem, *.key, *.p12, *.pfx, keybag*)

Coverage: files <= 400 MB are scanned in full; larger files are scanned over their
first 64 MB and reported as PARTIAL (see the coverage section of the output).

Usage: python -u scripts/privkey_scan.py
"""
import os
import re
import sys

from cryptography.hazmat.primitives import serialization

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
A = os.path.join(WD, 'analysis')
ROOTFS = os.path.join(A, 'rootfs_extract')
IPSW = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'

PEM_RE = re.compile(rb'-----BEGIN ([A-Z0-9 ]*?)PRIVATE KEY-----')
NAME_RE = re.compile(r'(?i)(keybag|sakskey|authdata|\.p12$|\.pfx$|\.key$|private)')
MARKERS = [b'sakskey', b'authdata', b'Keybag', b'keybag', b'kSecClass',
           b'AppleKeyStore', b'wrappedKey', b'VERSION_KEYBAG']

FULL_LIMIT = 400 * 1024 * 1024
PARTIAL = 64 * 1024 * 1024

hits_pem = []
hits_der = []
hits_marker = []
name_hits = []
partial = []
scanned = [0, 0]  # files, bytes


def der_candidates(data, base=0):
    """Yield offsets where a DER SEQUENCE with a plausible length could start."""
    i = 0
    n = len(data)
    while True:
        i = data.find(b'\x30\x82', i)
        if i < 0 or i + 4 > n:
            break
        ln = (data[i + 2] << 8) | data[i + 3]
        if 0x20 <= ln <= 0x3000 and i + 4 + ln <= n:
            yield i, 4 + ln
        i += 2


def scan_file(path):
    try:
        size = os.path.getsize(path)
    except OSError:
        return
    scanned[0] += 1
    mode = 'full'
    data = None
    try:
        if size > FULL_LIMIT:
            mode = 'partial(%d MB)' % (PARTIAL // (1024 * 1024))
            partial.append((path, size))
            with open(path, 'rb') as f:
                data = f.read(PARTIAL)
        else:
            with open(path, 'rb') as f:
                data = f.read()
    except Exception as e:
        print('  READ FAIL %s: %s' % (path, e))
        return
    if data is None:
        return
    scanned[1] += len(data)

    for m in PEM_RE.finditer(data):
        end = data.find(b'-----END', m.end())
        block = data[m.start():end + 40] if end > 0 else data[m.start():m.start() + 4000]
        try:
            key = serialization.load_pem_private_key(block, password=None)
            kind = type(key).__name__
            ksz = getattr(key, 'key_size', None)
            hits_pem.append((path, m.start(), m.group(1).decode() or 'PKCS#8', kind, ksz))
        except Exception as e:
            hits_pem.append((path, m.start(), m.group(1).decode() or 'PKCS#8',
                             'UNREADABLE (%s)' % type(e).__name__, None))

    # DER: only inside reasonably small regions, and confirm with cryptography
    seen = set()
    for off, ln in der_candidates(data):
        if off in seen:
            continue
        seen.add(off)
        blob = data[off:off + ln]
        # quick prefilter: version INTEGER 0 or 1 right after the header
        if blob[4:7] not in (b'\x02\x01\x00', b'\x02\x01\x01'):
            continue
        try:
            key = serialization.load_der_private_key(blob, password=None)
        except Exception:
            continue
        hits_der.append((path, off, type(key).__name__, getattr(key, 'key_size', None)))

    for mk in MARKERS:
        start = 0
        while True:
            j = data.find(mk, start)
            if j < 0:
                break
            hits_marker.append((path, j, mk.decode('latin1')))
            start = j + len(mk)
            if len([h for h in hits_marker if h[0] == path and h[2] == mk.decode('latin1')]) > 5:
                break

    if NAME_RE.search(os.path.basename(path)):
        name_hits.append((path, size))


def walk(root):
    for dirpath, dirnames, filenames in os.walk(root):
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            if os.path.islink(p):
                continue
            scan_file(p)


def main():
    roots = [('rootfs', ROOTFS), ('analysis', A), ('ipsw', IPSW)]
    for label, r in roots:
        if not os.path.isdir(r):
            print('missing root: %s' % r)
            continue
        print('--- walking %s (%s) ---' % (label, r))
        walk(r)
    print('\nscanned %d files, %.1f MB total' % (scanned[0], scanned[1] / 1e6))

    print('\n=== PEM PRIVATE KEY blocks (%d) ===' % len(hits_pem))
    for h in hits_pem:
        print('  %s @%d  type=%s key=%s size=%s' % h)
    print('\n=== DER private keys validated by cryptography (%d) ===' % len(hits_der))
    for h in hits_der:
        print('  %s @0x%x  %s size=%s' % h)
    print('\n=== key-material file names (%d) ===' % len(name_hits))
    for p, s in sorted(set(name_hits)):
        print('  %-110s %d B' % (p.replace(WD, '.'), s))
    print('\n=== symmetric-key/SEP markers (first 60) ===')
    for h in hits_marker[:60]:
        print('  %s @0x%x  %r' % (h[0].replace(WD, '.'), h[1], h[2]))
    print('  ... total marker hits: %d' % len(hits_marker))
    print('\n=== PARTIAL coverage (files > 400 MB, only first 64 MB scanned) ===')
    for p, s in partial:
        print('  %-110s %d B' % (p.replace(WD, '.'), s))
    if not partial:
        print('  (none)')


if __name__ == '__main__':
    main()
