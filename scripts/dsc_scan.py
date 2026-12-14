"""Locate MobileActivation client code inside the DSC sub-caches.

Scans uncompressed sub-caches .01..76 for XPC message names that only the
framework client can hold (Setup.app has none - verified). Reports per-file hits
and dumps printable context around each. Compressed/unreadable files are skipped.

Usage: python dsc_scan.py [outfile]
"""
import re
import sys

from dissect.apfs import APFS

DMG = r'D:\ios27\SystemOS_141-08646-234.dmg'
PRINT = re.compile(rb'[\x20-\x7e]{6,}')

MARKERS = [
    b'CreateActivationInfoXPCV2',
    b'HandleActivationInfoXPCV2',
    b'issueClientCertificateWithReferenceKey',
    b'copyAttestationDictionaryWithCompletionBlock',
    b'MobileActivationClient',
    b'MAActivationRecordHandler',
    b'ensureActivationWithCompletionHandler',
]


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else r'analysis\dsc_client_hits.txt'
    fh = open(DMG, 'rb')
    apfs = APFS(fh)
    node = apfs.volumes[0].root
    for part in ('System', 'Library', 'Caches', 'com.apple.dyld'):
        node = node.get(part).inode

    files = []
    for de in node.iterdir():
        if not de.is_file():
            continue
        n = de.name
        if n.endswith('.symbols') or n.endswith('.atlas'):
            continue
        files.append((n, de.inode))
    # main first, numeric .01..76 only (skip .77+ dylddata/readonly/linkedit)
    def key(item):
        n = item[0]
        if '.' not in n:
            return (0, 0)
        tail = n.rsplit('.', 1)[-1]
        if tail.isdigit():
            return (1, int(tail))
        return (9, 0)
    files.sort(key=key)
    files = [f for f in files if key(f)[0] <= 1 and key(f)[1] <= 76]
    print('scanning %d files' % len(files))

    hits = []            # (marker, filename, offset)
    found = set()
    for name, inode in files:
        try:
            st = inode.open()
            pos = 0
            window = b''
            while True:
                try:
                    chunk = st.read(8 << 20)
                except Exception as e:
                    print('  !! read fail in %s at %d: %s' % (name, pos, type(e).__name__))
                    break
                if not chunk:
                    break
                buf = window + chunk
                for m in MARKERS:
                    if m in found:
                        continue
                    idx = buf.find(m)
                    if idx >= 0:
                        off = pos - len(window) + idx
                        found.add(m)
                        hits.append((m, name, off, buf))
                        print('  HIT %s in %s @%d' % (m.decode(), name, off))
                window = buf[-256:]
                pos += len(chunk)
            st.close()
        except Exception as e:
            print('  skip %s: %s' % (name, e))
        if len(found) == len(MARKERS):
            break

    with open(out_path, 'w', encoding='utf-8') as out:
        for m, name, off, buf in hits:
            idx = buf.find(m)
            lo = max(0, idx - 4096)
            hi = min(len(buf), idx + 16384)
            out.write('=' * 76 + '\n')
            out.write('%s in %s @%d (window %d..%d)\n' % (m.decode(), name, off, lo, hi))
            seen = set()
            for s in PRINT.findall(buf[lo:hi]):
                if s not in seen:
                    seen.add(s)
                    out.write('   ' + s.decode('latin1') + '\n')
        missing = [m.decode() for m in MARKERS if m not in found]
        out.write('\nNOT FOUND: %s\n' % missing)
    print('not found:', [m.decode() for m in MARKERS if m not in found])
    print('wrote', out_path)
    fh.close()


if __name__ == '__main__':
    sys.exit(main())
