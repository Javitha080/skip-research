"""Extract specific paths out of the decrypted rootfs AEA via random access.

Usage: python aea_extract.py <paths-file> <dest-dir>
"""
import os
import sys
import time

from dissect.apfs import APFS

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from aea_ra import AeaRandomAccess  # noqa: E402


def main():
    paths_file = sys.argv[1]
    dest = sys.argv[2]
    paths = []
    with open(paths_file, encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#'):
                paths.append(line)
    want = set(paths)

    r = AeaRandomAccess()
    apfs = APFS(r)
    vol = apfs.volumes[0]
    print('volume:', vol.name)

    # build a directory cache for fast lookup
    def resolve(path):
        parts = [p for p in path.split('/') if p]
        node = vol.root
        for p in parts:
            try:
                de = node.get(p)
            except Exception:
                return None
            if de is None:
                return None
            try:
                node = de.inode
            except Exception:
                return None
        return node

    t0 = time.time()
    for path in sorted(want):
        out = os.path.join(dest, path.lstrip('/').replace('/', os.sep))
        if os.path.exists(out) and os.path.getsize(out) > 0:
            print('  = skip (exists) %s' % path)
            continue
        node = resolve(path)
        if node is None:
            print('  ! not found: %s' % path)
            continue
        os.makedirs(os.path.dirname(out), exist_ok=True)
        try:
            st = node.open()
        except Exception as e:
            print('  ! open failed %s: %s' % (path, e))
            continue
        n = 0
        try:
            with open(out, 'wb') as f:
                while True:
                    c = st.read(1 << 20)
                    if not c:
                        break
                    f.write(c)
                    n += len(c)
        except Exception as e:
            print('  ! read failed %s at %d: %s' % (path, n, e))
            continue
        print('  F %s (%d) %.1fs' % (path, n, time.time() - t0))
    print('done in %.1fs' % (time.time() - t0))


if __name__ == '__main__':
    main()
