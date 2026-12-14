"""Test: parse __objc_classlist of Setup binary -> class names."""
import struct
from pathlib import Path

RAW = Path(r"analysis\rootfs_extract\Applications\Setup.app\Setup").read_bytes()
ncmds = struct.unpack_from("<I", RAW, 16)[0]
SECTS = {}
o = 32
for _ in range(ncmds):
    cmd, sz = struct.unpack_from("<II", RAW, o)
    if cmd == 0x19:
        name = RAW[o + 8:o + 24].split(b"\x00")[0].decode()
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


def off2va(off):
    for k, (a, s, f) in SECTS.items():
        if f <= off < f + s:
            return a + (off - f)
    return None


def va2off(va):
    for k, (a, s, f) in SECTS.items():
        if a <= va < a + s:
            return f + (va - a)
    return None


addr, size, fo = SECTS["__DATA_CONST,__objc_classlist"]
print("classlist addr=%x size=%x fo=%x count=%d" % (addr, size, fo, size // 8))
names = []
for i in range(size // 8):
    ptr = struct.unpack_from("<Q", RAW, fo + i * 8)[0]
    cls = ptr & 0xFFFFFFFFFFFFFFF8
    co = va2off(cls)
    if co is None:
        names.append(("??badclass", hex(ptr)))
        continue
    data = struct.unpack_from("<Q", RAW, co + 24)[0] & 0xFFFFFFFFFFFFFFF8
    ro = va2off(data)
    if ro is None:
        names.append(("??badro", hex(data)))
        continue
    nameptr = struct.unpack_from("<Q", RAW, ro + 24)[0]
    no = va2off(nameptr)
    if no is None:
        names.append(("??badname", hex(nameptr)))
        continue
    end = RAW.index(b"\x00", no)
    names.append((RAW[no:end].decode("latin1"), ""))

print("total", len(names))
bad = [n for n in names if n[0].startswith("??")]
print("bad", len(bad), bad[:5])
for n, _ in names[:20]:
    print("   ", n)
