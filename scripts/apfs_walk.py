"""Walk/extract files from a decrypted APFS image using dissect.apfs.

Usage:
  python apfs_walk.py <dmg> --list <out.txt>
  python apfs_walk.py <dmg> --extract <regex> --dest <dir>
  python apfs_walk.py <dmg> --paths <file-with-paths> --dest <dir>

Symlinks are recorded, decmpfs-compressed files are decompressed transparently
by dissect (DecmpfsStream).
"""
import argparse
import os
import re
import shutil
import sys
import time
import traceback

from dissect.apfs import APFS


def walk(root):
    """Iterative (path, INode, DirectoryEntry) walk of a directory tree."""
    stack = [('/', root)]
    while stack:
        path, inode = stack.pop()
        try:
            entries = list(inode.iterdir())
        except Exception as e:
            print('  ! iterdir failed at %s: %s' % (path, e), file=sys.stderr)
            continue
        for de in entries:
            p = path.rstrip('/') + '/' + de.name
            try:
                child = de.inode
            except Exception as e:
                print('  ! inode failed for %s: %s' % (p, e), file=sys.stderr)
                continue
            yield p, child, de
            # NB: dissect DirectoryEntry/INode type tests are METHODS, not properties
            if de.is_dir():
                stack.append((p, child))


def open_stream(inode):
    try:
        return inode.open()
    except Exception:
        return None


def cmd_list(args):
    fh = open(args.dmg, 'rb')
    apfs = APFS(fh)
    t0 = time.time()
    with open(args.list, 'w', encoding='utf-8', errors='replace') as out:
        for vi, vol in enumerate(apfs.volumes):
            out.write('# volume[%d] name=%r uuid=%s sealed=%s\n' % (
                vi, vol.name, vol.uuid, vol.is_sealed))
            n = 0
            for path, inode, de in walk(vol.root):
                # NB: dissect type tests are METHODS, not properties
                kind = 'l' if de.is_symlink() else ('d' if de.is_dir() else '-')
                extra = ''
                if de.is_symlink():
                    try:
                        extra = ' -> ' + inode.readlink()
                    except Exception as e:
                        extra = ' -> <err %s>' % e
                elif de.is_file():
                    try:
                        extra = ' size=%d' % inode.size
                    except Exception:
                        extra = ' size=?'
                comp = inode.is_compressed() if callable(getattr(inode, 'is_compressed', None)) else False
                out.write('%s %s%s%s\n' % (kind, path, extra, ' [compressed]' if comp else ''))
                n += 1
            print('volume[%d] %r: %d entries in %.1fs' % (vi, vol.name, n, time.time() - t0))
    fh.close()
    print('wrote', args.list)


def extract_one(inode, dest_path, symlink_target=None):
    os.makedirs(os.path.dirname(dest_path), exist_ok=True)
    # a stale run may have created a DIRECTORY at this path (or vice versa) - clear it
    if os.path.isdir(dest_path) and not os.path.islink(dest_path):
        shutil.rmtree(dest_path, ignore_errors=True)
    elif os.path.lexists(dest_path) and symlink_target is None:
        try:
            os.remove(dest_path)
        except OSError:
            pass
    if symlink_target is not None:
        if os.path.lexists(dest_path):
            os.remove(dest_path)
        try:
            os.symlink(symlink_target, dest_path)
        except Exception:
            with open(dest_path, 'w', encoding='utf-8', errors='replace') as f:
                f.write('SYMLINK -> %s' % symlink_target)
        return 0
    st = open_stream(inode)
    if st is None:
        return -1
    size = 0
    with open(dest_path, 'wb') as out:
        while True:
            chunk = st.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)
            size += len(chunk)
    try:
        st.close()
    except Exception:
        pass
    return size


def cmd_extract(args):
    fh = open(args.dmg, 'rb')
    apfs = APFS(fh)
    rx = re.compile(args.extract, re.I) if args.extract else None
    want = None
    if args.paths:
        want = set()
        with open(args.paths, encoding='utf-8', errors='replace') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    want.add(line.rstrip('/'))

    extracted = 0
    bytes_out = 0
    for vi, vol in enumerate(apfs.volumes):
        print('volume[%d] %r' % (vi, vol.name))
        for path, inode, de in walk(vol.root):
            hit = False
            if rx is not None and rx.search(path):
                hit = True
            if want is not None and path in want:
                hit = True
            if not hit:
                continue
            if de.is_dir():
                os.makedirs(os.path.join(args.dest, path.lstrip('/')), exist_ok=True)
                continue
            rel = os.path.join(args.dest, path.lstrip('/'))
            if de.is_symlink():
                try:
                    tgt = inode.readlink()
                except Exception:
                    tgt = None
                extract_one(inode, rel, symlink_target=tgt)
                print('  L %s -> %s' % (path, tgt))
            else:
                n = extract_one(inode, rel)
                if n < 0:
                    print('  ! open failed: %s' % path, file=sys.stderr)
                    continue
                bytes_out += n
                print('  F %s (%d)' % (path, n))
            extracted += 1
    fh.close()
    print('extracted %d entries, %d bytes -> %s' % (extracted, bytes_out, args.dest))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('dmg')
    ap.add_argument('--list', help='write full listing to this file')
    ap.add_argument('--extract', help='regex of paths to extract')
    ap.add_argument('--paths', help='file with exact paths to extract')
    ap.add_argument('--dest', default=r'analysis\rootfs_extract')
    args = ap.parse_args()

    if args.list:
        cmd_list(args)
    elif args.extract or args.paths:
        cmd_extract(args)
    else:
        ap.error('need --list or --extract/--paths')


if __name__ == '__main__':
    try:
        main()
    except Exception:
        traceback.print_exc()
        sys.exit(1)
