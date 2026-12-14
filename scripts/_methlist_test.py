"""Walk __objc_methlist (relative method lists) + verify name decoding."""
import struct
import sys
sys.path.insert(0, "scripts")
from macho_setup import MachO

m = MachO(r"analysis\rootfs_extract\Applications\Setup.app\Setup")
a, s, f = m.sect("__TEXT", "__objc_methlist")
print("methlist %#x size %#x" % (a, s))
raw = m.raw
off = f
end = f + s
n = 0
sample = []
while off + 8 <= end:
    entsize_flags, count = struct.unpack_from("<II", raw, off)
    entsize = entsize_flags & 0xFFFF
    rel = bool(entsize_flags & 0x80000000)
    if count == 0 or entsize < 8 or entsize > 64 or off + 8 + count * entsize > end:
        print("STOP at %#x: flags=%#x entsize=%d count=%d" % (off, entsize_flags, entsize, count))
        break
    base = off + 8
    for i in range(count):
        e = base + i * entsize
        if rel:
            nrel, trel, irel = struct.unpack_from("<iii", raw, e)
            nva = (e + nrel) & 0xFFFFFFFF
            # name rel is relative to the field's own address (e)
            nva = e + nrel
            tva = e + 4 + trel
            imp = e + 8 + irel
            name = m.cstr(nva)
        else:
            nv, tv, iv = struct.unpack_from("<QQQ", raw, e)
            name = m.cstr(m.decode(nv))
            imp = m.decode(iv)
        n += 1
        if name and ("ensureActivation" in name or len(sample) < 5):
            sample.append((name, hex(imp), "rel" if rel else "abs"))
    off = base + count * entsize
print("total methods walked:", n, "final off=%#x section end=%#x" % (off, end))
for x in sample[:10]:
    print("   ", x)
