"""Map cstring VMs to their __cfstring constant addresses (and resolve
arbitrary __cfstring addresses back to text). Needed because option/entitle-
ment strings are referenced through CFString constants, not direct ADRP.

Usage:
  python cfstr_xrefs.py <macho> --to-cfstr 0x1003bd6dc [0x1003bdc76 ...]
  python cfstr_xrefs.py <macho> --from-cfstr 0x1003f7f88
"""
import struct
import sys

import macho_info as mi


def main():
    path = sys.argv[1]
    mode = sys.argv[2]
    d, segs, symtab, dyld_info, dylibs, uuid = mi.parse(path)
    vmap = [(n, v, v + vs, fo, fs) for n, v, vs, fo, fs, _ in segs]

    def vm2off(vm):
        for _, a, b, fo, fs in vmap:
            if a <= vm < b and (vm - a) < fs:
                return fo + (vm - a)
        return None

    # locate __cfstring
    cf = None
    for sn, segn, addr, size in [s for g in segs for s in g[5]]:
        if sn == "__cfstring":
            cf = (addr, size)
    if not cf:
        print("no __cfstring")
        return 1
    addr, size = cf
    TEXT_BASE = 0x100000000  # preferred base high bits for this image

    def resolve(v):
        """Chained-fixup pointer -> real VM (low32 | image base)."""
        for c in (v, (v & 0xFFFFFFFF) | TEXT_BASE, v & 0xFFFFFFFF):
            o = vm2off(c)
            if o is not None:
                return c, o
        return None, None

    if mode == "--to-cfstr":
        targets = set(int(x, 16) for x in sys.argv[3:])
        for i in range(0, size, 32):
            o = vm2off(addr + i)
            if o is None or o + 32 > len(d):
                continue
            s = struct.unpack_from("<Q", d, o + 16)[0]
            sv, so = resolve(s)
            if sv in targets:
                ln = struct.unpack_from("<Q", d, o + 24)[0]
                txt = d[so:so + min(ln, 90)].decode("latin1", "replace") if so else "?"
                print("  cfstr 0x%x -> 0x%x len=%d %r" % (addr + i, sv, ln, txt))
    else:
        for a in (int(x, 16) for x in sys.argv[3:]):
            o = vm2off(a)
            s = struct.unpack_from("<Q", d, o + 16)[0]
            ln = struct.unpack_from("<Q", d, o + 24)[0]
            sv, so = resolve(s)
            txt = d[so:so + min(ln, 200)].decode("latin1", "replace") if so else "?"
            print("  cfstr 0x%x -> str 0x%x len=%d %r" % (a, sv, ln, txt))
    return 0


if __name__ == "__main__":
    sys.exit(main())
