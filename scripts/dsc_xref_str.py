"""Find references (8-byte pointers or relative int32) to a DSC string vmaddr.

Streams one sub-cache at a time; lazily loads caches for string reads.

Usage: python dsc_xref_str.py <substring> [--variants]
"""
import struct
import sys

from dissect.apfs import APFS

DMG = r"D:\ios27\SystemOS_141-08646-234.dmg"
PRINTABLE = set(range(0x20, 0x7f))


class DSC:
    def __init__(self, variants=False):
        fh = open(DMG, "rb")
        apfs = APFS(fh)
        node = apfs.volumes[0].root
        for part in ("System", "Library", "Caches", "com.apple.dyld"):
            node = node.get(part).inode
        self.inodes = {}
        for de in node.iterdir():
            if not de.is_file() or not de.name.startswith("dyld_shared_cache_arm64e."):
                continue
            n = de.name
            if variants:
                self.inodes[n] = de.inode
            else:
                tail = n.rsplit(".", 1)[-1]
                if tail.isdigit() and int(tail) <= 76:
                    self.inodes[n] = de.inode
        self.names = sorted(self.inodes)
        self.maps = []
        self.data = {}       # name -> bytes (small working set)

    def read(self, name):
        if name in self.data:
            return self.data[name]
        try:
            st = self.inodes[name].open()
            ch = []
            while True:
                b = st.read(1 << 24)
                if not b:
                    break
                ch.append(b)
            st.close()
            d = b"".join(ch)
        except Exception as e:
            print("read fail %s: %s" % (name, type(e).__name__))
            return None
        if d[:15] == b"dyld_v1  arm64e":
            moff, mcnt = struct.unpack_from("<II", d, 0x10)
            for i in range(mcnt):
                addr, size, foff, _a, _b = struct.unpack_from("<QQQII", d, moff + i * 32)
                self.maps.append((addr, size, foff, name))
        if len(self.data) > 6:
            # drop oldest non-current
            k = next(iter(self.data))
            del self.data[k]
        self.data[name] = d
        return d

    def off2vm(self, name, off):
        for addr, size, foff, n in self.maps:
            if n == name and foff <= off < foff + size:
                return addr + (off - foff)
        return None

    def vm2off(self, vm):
        for addr, size, foff, n in self.maps:
            if addr <= vm < addr + size:
                return n, foff + (vm - addr)
        return None, None

    def cstr(self, vm, lim=80):
        n, o = self.vm2off(vm)
        if n is None:
            return None
        d = self.read(n)[o:o + lim]
        z = d.find(b"\x00")
        if z < 0:
            z = lim
        raw = d[:z]
        if not raw or any(c not in PRINTABLE for c in raw):
            return None
        return raw.decode("latin1")


def main():
    sub = sys.argv[1]
    variants = "--variants" in sys.argv
    dsc = DSC(variants)

    # pass 1: locate string (streaming)
    needle = sub.encode() + b"\x00"
    hits = []
    for n in dsc.names:
        d = dsc.read(n)
        if d is None:
            continue
        p = d.find(needle)
        while p >= 0:
            vm = dsc.off2vm(n, p)
            if vm is not None:
                hits.append((n, p, vm))
            p = d.find(needle, p + 1)
    if not hits:
        for n in dsc.names:
            d = dsc.read(n)
            if d is None:
                continue
            p = d.find(sub.encode())
            while p >= 0:
                vm = dsc.off2vm(n, p)
                if vm is not None:
                    hits.append((n, p, vm))
                p = d.find(sub.encode(), p + 1)
    print("string hits:")
    for n, p, vm in hits:
        print("  %s @%#x  vm=%#x" % (n, p, vm), flush=True)
    if not hits:
        return

    # pass 2: pointer refs (streaming again); arm64e DSC pointers may be
    # ptrauth-signed, so compare on the low 48 bits with numpy
    import numpy as np

    MASK = np.uint64(0xFFFFFFFFFFFF)
    for n in dsc.names:
        d = dsc.read(n)
        if d is None:
            continue
        arr = np.frombuffer(d[:len(d) // 8 * 8], dtype=np.uint64)
        for _sn, _sp, vm in hits:
            idx = np.nonzero((arr & MASK) == np.uint64(vm))[0]
            for i in idx.tolist():
                q = i * 8
                tv = struct.unpack_from("<Q", d, q + 8)[0] & 0xFFFFFFFFFFFF \
                    if q + 24 <= len(d) else 0
                iv = struct.unpack_from("<Q", d, q + 16)[0] & 0xFFFFFFFFFFFF \
                    if q + 24 <= len(d) else 0
                tstr = dsc.cstr(tv, 60)
                imp_ok = dsc.vm2off(iv)[0] is not None
                kind = "ptr"
                if tstr and tstr[0] in "v@VvBQIqfd@!#:^{[" and imp_ok:
                    kind = "METHOD_T"
                elif q + 8 <= len(d):
                    nv = struct.unpack_from("<Q", d, q + 8)[0] & 0xFFFFFFFFFFFF
                    kind = "selref?" if dsc.vm2off(nv)[0] is None else "ptr"
                print("  ptr-ref %s @%#x -> vm=%#x kind=%s types=%r imp=%#x" % (
                    n, q, vm, kind, tstr, iv), flush=True)

    # pass 3: relative refs only in files holding the string
    for sn, _sp, svm in hits:
        d = dsc.read(sn)
        if d is None:
            continue
        for p2 in range(0, len(d) - 4, 4):
            v = struct.unpack_from("<i", d, p2)[0]
            if p2 + v == svm and 0 < abs(v) < 0x400000:
                iv = struct.unpack_from("<i", d, p2 + 8)[0] if p2 + 12 <= len(d) else 0
                base = dsc.off2vm(sn, p2 + 8)
                imp_vm = (base + iv) if base is not None else 0
                print("  rel-ref %s @%#x v=%d imp=%#x" % (sn, p2, v, imp_vm), flush=True)


if __name__ == "__main__":
    main()
