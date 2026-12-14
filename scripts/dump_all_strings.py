"""Dump all printable ASCII strings (>=4 chars) with file offsets from a Mach-O."""
import re
import sys
import os

PRINT = re.compile(rb'[\x20-\x7e]{4,}')


def dump(path, out):
    data = open(path, 'rb').read()
    n = 0
    with open(out, 'w', encoding='utf-8', errors='replace') as f:
        for m in PRINT.finditer(data):
            f.write('%08x\t%s\n' % (m.start(), m.group().decode('latin1')))
            n += 1
    return n, len(data)


if __name__ == '__main__':
    jobs = [
        (r'analysis\rootfs_extract\usr\libexec\mobileactivationd', r'analysis\maps\ma_all.txt'),
        (r'analysis\rootfs_extract\System\Library\DataClassMigrators\MobileActivationMigrator.migrator\MobileActivationMigrator', r'analysis\maps\mig_all.txt'),
        (r'analysis\rootfs_extract\usr\libexec\lockdownd', r'analysis\maps\ld_all.txt'),
        (r'analysis\rootfs_extract\Applications\Setup.app\Setup', r'analysis\maps\setup_all.txt'),
    ]
    os.makedirs(r'analysis\maps', exist_ok=True)
    for src, dst in jobs:
        if not os.path.isfile(src):
            print('MISSING', src)
            continue
        n, size = dump(src, dst)
        print('%s -> %s : %d strings, %d bytes' % (src, dst, n, size))
