"""Hexdump head of __objc_methlist to learn layout."""
import struct
import sys
sys.path.insert(0, "scripts")
from macho_setup import MachO

m = MachO(r"analysis\rootfs_extract\Applications\Setup.app\Setup")
a, s, f = m.sect("__TEXT", "__objc_methlist")
raw = m.raw
for i in range(0, 0x80, 16):
    w = struct.unpack_from("<4Q", raw, f + i)
    print("%#x: %s | %s" % (a + i, " ".join("%016x" % x for x in w),
                            " ".join("%08x" % x for x in struct.unpack_from("<4I", raw, f + i))))

# resolve first entries as absolute and relative
print("\nfirst header:", [hex(x) for x in struct.unpack_from("<II", raw, f)])
e = f + 8
for i in range(3):
    nv, tv, iv = struct.unpack_from("<QQQ", raw, e)
    print("entry%d abs name=%s imp=%s" % (i, m.cstr(m.decode(nv)) if nv else None, hex(m.decode(iv))))
    nr, tr, ir = struct.unpack_from("<iii", raw, e)
    print("      rel name=%r imp_off=%d" % (m.cstr(e + nr), ir))
    e += 24

# how many pointers in section point into classname/methname ranges?
cn_a, cn_s, _ = m.sect("__TEXT", "__objc_classname")
mn_a, mn_s, _ = m.sect("__TEXT", "__objc_methname")
hits = 0
vals = struct.unpack_from("<%dQ" % (s // 8), raw, f)
import collections
kinds = collections.Counter()
for v in vals:
    d = m.decode(v) if v else 0
    if isinstance(d, int):
        if cn_a <= d < cn_a + cn_s:
            kinds["classname"] += 1
        elif mn_a <= d < mn_a + mn_s:
            kinds["methname"] += 1
        elif 0x100004df8 <= d < 0x100261c7c:
            kinds["text"] += 1
print("ptr kinds in methlist:", kinds, "of", len(vals), "slots")
