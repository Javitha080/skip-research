"""Scan the DSC .symbols file for MobileActivation-related symbol names.

The SystemOS cryptex contains dyld_shared_cache_arm64e.symbols (1.25 GB) - a
flat nlist/string table for every image in the shared cache. Linear-scanning it
for 'activat'/'MobileActivation' yields the complete client-side API surface
(class + method names) without extracting anything.

Usage: python dsc_symbols_scan.py [outfile]
"""
import re
import sys

from dissect.apfs import APFS

DMG = r'D:\ios27\SystemOS_141-08646-234.dmg'
SYMBOLS = '/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e.symbols'
PRINT = re.compile(rb'[\x20-\x7e]{4,}')
WANT = re.compile(rb'(activat|MobileActivation|BuddyEnrollment|BuddyActivation)', re.I)


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else r'analysis\dsc_activation_symbols.txt'
    fh = open(DMG, 'rb')
    apfs = APFS(fh)
    node = apfs.volumes[0].root
    for part in SYMBOLS.strip('/').split('/'):
        node = node.get(part).inode
    size = node.size
    print('symbols file: %d bytes' % size)
    st = node.open()
    seen = set()
    hits = []
    pos = 0
    window = b''
    while pos < size:
        chunk = st.read(16 << 20)
        if not chunk:
            break
        buf = window + chunk
        for m in PRINT.finditer(buf):
            s = m.group()
            if WANT.search(s) and s not in seen:
                seen.add(s)
                hits.append(s.decode('latin1'))
        window = buf[-128:]
        pos += len(chunk)
    st.close()
    fh.close()
    hits.sort()
    print('scanned %d/%d, %d unique hits' % (pos, size, len(hits)))
    with open(out_path, 'w', encoding='utf-8') as f:
        for h in hits:
            f.write(h + '\n')
    print('wrote', out_path)
    for h in hits[:40]:
        print('  ', h)


if __name__ == '__main__':
    sys.exit(main())
