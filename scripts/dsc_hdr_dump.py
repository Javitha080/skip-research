"""Dump dyld_cache_header of the main cache + find candidate image tables
by validating (offset,count) pairs against mapping vm ranges and path strings."""
import struct

from dissect.apfs import APFS

DMG = r"D:\ios27\SystemOS_141-08646-234.dmg"
MAIN = "dyld_shared_cache_arm64e"

fh = open(DMG, "rb")
apfs = APFS(fh)
node = apfs.volumes[0].root
for part in ("System", "Library", "Caches", "com.apple.dyld"):
    node = node.get(part).inode
inodes = {}
for de in node.iterdir():
    if de.is_file() and de.name.startswith("dyld_shared_cache"):
        inodes[de.name] = de.inode
inode = inodes[MAIN]

# global mappings from every subcache (image addrs live anywhere)
GLOBAL_MAPS = []
for nm, ino in inodes.items():
    try:
        s2 = ino.open()
        h2 = s2.read(0x1000)
        mo, mc = struct.unpack_from("<II", h2, 16)
        if 0x40 <= mo < 0x10000 and 1 <= mc <= 64:
            s2.seek(mo)
            r2 = s2.read(mc * 32)
            for i in range(mc):
                a, sz, fo, _, _ = struct.unpack_from("<QQQII", r2, i * 32)
                GLOBAL_MAPS.append((a, sz))
        s2.close()
    except Exception:
        pass
print("global mappings: %d (vm %#x..%#x)" % (
    len(GLOBAL_MAPS), min(a for a, _ in GLOBAL_MAPS),
    max(a + s for a, s in GLOBAL_MAPS)))

st = inode.open()
st.seek(0, 2)
size = st.tell()
st.seek(0)
hdr = st.read(0x400)
print("file size: %#x" % size)
print("magic:", hdr[:16])
mapping_off, mapping_cnt = struct.unpack_from("<II", hdr, 16)
print("mappingOffset=%#x mappingCount=%d" % (mapping_off, mapping_cnt))

st.seek(mapping_off)
raw = st.read(mapping_cnt * 32)
maps = []
for i in range(mapping_cnt):
    addr, sz, foff, maxp, initp = struct.unpack_from("<QQQII", raw, i * 32)
    maps.append((addr, sz, foff))
    print("  map: vm %#x size %#x file %#x" % (addr, sz, foff))

print("\nheader u64 fields (offset: value) that look like file offsets:")
for off in range(0x20, 0x300, 8):
    v = struct.unpack_from("<Q", hdr, off)[0]
    if 0x1000 < v < size:
        # possible offset; check plausible count fields around
        print("  +%#x: %#x" % (off, v))

print("\nheader u32 pairs (offset: off,count):")
for off in range(0x20, 0x300, 4):
    a, b = struct.unpack_from("<II", hdr, off)
    if 0x1000 < a < size and 100 < b < 60000:
        print("  +%#x: off=%#x count=%d" % (off, a, b))

# validate any candidate: entry 40B {addr,size,modTime,inode,pathFileOffset,pad}
def try_table(off, cnt, esz=40):
    if off + cnt * esz > size:
        return None
    st.seek(off)
    raw = st.read(cnt * esz)
    out = []
    for i in range(cnt):
        addr, sz = struct.unpack_from("<QQ", raw, i * esz)
        pathoff = struct.unpack_from("<I", raw, i * esz + 32)[0]
        if not any(a <= addr < a + s for a, s in GLOBAL_MAPS):
            return None
        if pathoff >= size:
            return None
        st.seek(pathoff)
        p = st.read(300)
        e = p.find(b"\x00")
        if not (0 < e < 300) or p[:1] != b"/":
            return None
        out.append((addr, sz, p[:e].decode("latin1")))
    return out

print("\nvalidating candidates...")
found = None
for off in range(0x20, 0x300, 4):
    a, b = struct.unpack_from("<II", hdr, off)
    if 0x1000 < a < size and 100 < b < 60000:
        t = try_table(a, b)
        if t:
            print("  HIT at +%#x: %d images, e.g. %s" % (off, b, t[0][2]))
            found = t
            break
        # also u64 pair interpretation
    a8, b8 = struct.unpack_from("<QQ", hdr, off) if off + 16 <= 0x300 else (0, 0)
    if off % 8 == 0 and 0x1000 < a8 < size and 100 < b8 < 60000:
        t = try_table(a8, b8)
        if t:
            print("  HIT(u64) at +%#x: %d images, e.g. %s" % (off, b8, t[0][2]))
            found = t
            break

if found:
    import json
    with open(r"analysis\dsc_images.json", "w", encoding="utf-8") as f:
        json.dump(found, f)
    print("wrote analysis/dsc_images.json (%d)" % len(found))
else:
    print("no image table found in header range")
fh.close()
