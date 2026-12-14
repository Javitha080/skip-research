"""Verify extracted files against their real APFS sizes.

Walks the local extraction tree, resolves each relative path in the image,
and reports size mismatches / missing files.
"""
import os
import sys

from dissect.apfs import APFS

DMG = r'analysis\OS_141-10105-224.dmg'
DEST = r'analysis\rootfs_extract'


def resolve(root, rel):
    node = root
    for part in rel.split(os.sep):
        if not part:
            continue
        try:
            node = node.get(part).inode
        except Exception:
            return None, 'noent:' + part
    return node, None


def main():
    fh = open(DMG, 'rb')
    apfs = APFS(fh)
    root = apfs.volumes[0].root

    ok = bad = miss = 0
    problems = []
    for dirpath, dirnames, filenames in os.walk(DEST):
        for fn in filenames:
            local = os.path.join(dirpath, fn)
            rel = os.path.relpath(local, DEST)
            node, err = resolve(root, rel)
            if node is None:
                miss += 1
                if len(problems) < 40:
                    problems.append('MISSING-IN-IMAGE %s (%s)' % (rel, err))
                continue
            try:
                want = node.size
            except Exception as e:
                bad += 1
                if len(problems) < 40:
                    problems.append('SIZE-ERR %s: %s' % (rel, e))
                continue
            have = os.path.getsize(local)
            if have == want:
                ok += 1
            else:
                bad += 1
                if len(problems) < 60:
                    problems.append('MISMATCH %s: local=%d apfs=%d' % (rel, have, want))

    print('ok=%d mismatch=%d missing=%d' % (ok, bad, miss))
    for p in problems:
        print(' ', p)
    fh.close()


if __name__ == '__main__':
    sys.exit(main())
