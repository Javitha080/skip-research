"""Decode classlist with arm64e chained-fixup/auth pointer heuristics."""
import struct
from pathlib import Path

RAW = Path(r"analysis\rootfs_extract\Applications\Setup.app\Setup").read_bytes()
ncmds = struct.unpack_from("<I", RAW, 16)[0]
SECTS = {}
CMDS = []
o = 32
for _ in range(ncmds):
    cmd, sz = struct.unpack_from("<II", RAW, o)
    CMDS.append(cmd)
    if cmd == 0x19:
        vm, vs, fo, fs = struct.unpack_from("<QQQQ", RAW, o + 24)
        nsects = struct.unpack_from("<I", RAW, o + 64)[0]
        so = o + 72
        for _s in range(nsects):
            sn = RAW[so:so + 16].split(b"\x00")[0].decode()
            sg = RAW[so + 16:so + 32].split(b"\x00")[0].decode()
            addr, size = struct.unpack_from("<QQ", RAW, so + 32)
            sectfo = struct.unpack_from("<I", RAW, so + 48)[0]
            SECTS[sg + "," + sn] = (addr, size, sectfo)
            so += 80
    o += sz

print("has chained fixups LC(0x80000034):", 0x80000034 in CMDS,
      " LC_DYLD_INFO_ONLY(0x80000022):", 0x80000022 in CMDS,
      " LC_DYLD_INFO(0x22):", 0x22 in CMDS)
# also print all distinct cmds
print("cmds:", sorted(set(hex(c) for c in CMDS)))


def va2off(va):
    for k, (a, s, f) in SECTS.items():
        if a <= va < a + s and va - a < s:
            return f + (va - a)
    return None


def decode(v):
    """chained arm64e userland64/auth64 hybrid: target offset from image base."""
    return 0x100000000 + (v & 0xFFFFFFFF)


addr, size, fo = SECTS["__DATA_CONST,__objc_classlist"]
for i in range(3):
    v = struct.unpack_from("<Q", RAW, fo + i * 8)[0]
    print("entry raw=%016x" % v)
    cls = decode(v)
    co = va2off(cls)
    print("   cls va=%x off=%s" % (cls, co))
    if co is None:
        continue
    isa, super_, cache, data = struct.unpack_from("<QQQQ", RAW, co)
    print("   isa=%016x super=%016x cache=%016x data=%016x" % (isa, super_, cache, data))
    ro = decode(data)
    roo = va2off(ro)
    print("   ro va=%x off=%s" % (ro, roo))
    if roo is None:
        continue
    flags, istart, isize, reserved = struct.unpack_from("<IIII", RAW, roo)
    ivl, namep, meth, prot, ivar, prop = struct.unpack_from("<QQQQQQ", RAW, roo + 16)
    print("   flags=%x istart=%d isize=%d" % (flags, istart, isize))
    print("   ivl=%016x name=%016x meth=%016x prot=%016x ivar=%016x prop=%016x"
          % (ivl, namep, meth, prot, ivar, prop))
    for label, p in (("name", namep), ("meth", meth)):
        po = va2off(p if p < 0x100000000 else decode(p))
        po2 = va2off(decode(p))
        if po is not None:
            print("   %s plain: %r" % (label, RAW[po:po + 60]))
        elif po2 is not None:
            print("   %s decoded: %r" % (label, RAW[po2:po2 + 60]))
        else:
            print("   %s: unresolved %016x" % (label, p))
