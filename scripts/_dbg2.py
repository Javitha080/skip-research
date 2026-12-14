"""Debug class_ro layout for failing classes + isa/metaclass sanity."""
import struct
import sys
sys.path.insert(0, "scripts")
from macho_setup import MachO

m = MachO(r"analysis\rootfs_extract\Applications\Setup.app\Setup")
cn_a, cn_s, cn_f = m.sect("__TEXT", "__objc_classname")
print("classname range %#x-%#x" % (cn_a, cn_a + cn_s))


def try_ro(ro_va, tag):
    ro = m.va2off(ro_va)
    if ro is None:
        return None
    flags, istart, isize, reserved = struct.unpack_from("<IIII", m.raw, ro)
    ivl, namep, meth, prot, ivar, prop = struct.unpack_from("<QQQQQQ", m.raw, ro + 16)
    nva = m.decode(namep)
    name = m.cstr(nva) if isinstance(nva, int) else None
    ok = name and cn_a <= (nva or 0) < cn_a + cn_s
    if ok:
        print("   [%s] ro=%#x flags=%#x istart=%d isize=%d name=%s" %
              (tag, ro_va, flags, istart, isize, name))
    return name if ok else None


# 1) sample a working class: relation cls-ro, isa target
cnt = 0
for rawv, dec in m.classlist():
    if isinstance(dec, tuple):
        continue
    info = m.class_ro(dec)
    if info and info["name"]:
        co = m.va2off(dec)
        isa = m.decode(m.fix(co))
        ro = m.decode(m.fix(co + 32))
        print("WORK cls=%#x ro=%#x (delta %d) isa=%#x name=%s" %
              (dec, ro, dec - ro if isinstance(ro, int) else -1, isa, info["name"]))
        # parse metaclass as class_ro
        try_ro(isa, "metaclass")
        cnt += 1
        if cnt >= 3:
            break

# 2) failing classes: try ro = decode(+32) & ~7 and & ~3
print("\nFAILING:")
shown = 0
for rawv, dec in m.classlist():
    if isinstance(dec, tuple):
        continue
    info = m.class_ro(dec)
    if info and info["name"]:
        continue
    co = m.va2off(dec)
    raw32 = m.fix(co + 32)
    raw24 = m.fix(co + 24)
    print(" cls=%#x +24=%016x +32=%016x" % (dec, raw24, raw32))
    d = m.decode(raw32)
    if isinstance(d, int):
        for mask in (0, ~7 & 0xFFFFFFFF, ~3 & 0xFFFFFFFF):
            if try_ro((d & mask) if mask else d, "m%x" % mask):
                break
    shown += 1
    if shown >= 6:
        break
