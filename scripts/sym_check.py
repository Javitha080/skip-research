"""Raw SYMTAB scan: verify presence/absence of specific symbols, and
classify them (undefined import vs defined). Independent of macho_info.

Usage: python sym_check.py <macho> <needle> [<needle> ...]
"""
import struct
import sys


def load(path):
    d = open(path, "rb").read()
    ncmds = struct.unpack_from("<I", d, 16)[0]
    off = 32
    symtab = None
    for _ in range(ncmds):
        cmd, sz = struct.unpack_from("<II", d, off)
        if cmd == 2:
            symtab = struct.unpack_from("<IIII", d, off + 8)
        off += sz
    return d, symtab


def main():
    path = sys.argv[1]
    needles = sys.argv[2:]
    d, symtab = load(path)
    if not symtab:
        print("no symtab")
        return 1
    symoff, nsyms, stroff, strsize = symtab
    # index strtab for quick contains()
    strtab = d[stroff:stroff + strsize]
    print("== strtab contains() ==")
    for n in needles:
        b = n.encode()
        found = b in strtab
        print("  %-45s strtab:%s" % (n, "YES" if found else "no"))
    print("== matching nlist entries ==")
    for i in range(nsyms):
        o = symoff + i * 16
        n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from("<IBBhQ", d, o)
        if n_strx == 0 or stroff + n_strx >= stroff + strsize:
            continue
        end = strtab.find(b"\x00", n_strx)
        name = strtab[n_strx:end].decode("latin1", "replace")
        for n in needles:
            if n in name:
                kind = "UNDEF(import)" if (n_type & 0xE) == 0 else "defined sect=%d" % n_sect
                print("  %-50s type=0x%02x %s value=0x%x" % (name, n_type, kind, n_value))
    return 0


if __name__ == "__main__":
    sys.exit(main())
