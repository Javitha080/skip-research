"""Map (subcache file, file-offset) -> owning dyld image name (iOS 27 DSC).

Image table lives in the main cache as 32-byte entries:
    +0  u64 vm_address
    +24 u32 pathFileOffset  (path NUL-string in main cache)
Auto-discovers the table start by validating entries against the global
mapping set and path strings.

Usage:
  python dsc_image_map2.py                # stats
  python dsc_image_map2.py FILE OFF...    # attribute offsets
  python dsc_image_map2.py --hits FILE    # attribute all offsets in a hits file
"""
import re
import struct
import sys

from dissect.apfs import APFS

DMG = r"D:\ios27\SystemOS_141-08646-234.dmg"
CACHE_DIR = ("System", "Library", "Caches", "com.apple.dyld")
MAIN = "dyld_shared_cache_arm64e"


def load_all():
    fh = open(DMG, "rb")
    apfs = APFS(fh)
    node = apfs.volumes[0].root
    for part in CACHE_DIR:
        node = node.get(part).inode
    inos = {de.name: de.inode for de in node.iterdir() if de.is_file()}
    return fh, inos


def subcache_maps(st):
    st.seek(0)
    h = st.read(0x1000)
    mo, mc = struct.unpack_from("<II", h, 16)
    if not (0x40 <= mo < 0x10000 and 1 <= mc <= 64):
        return []
    st.seek(mo)
    raw = st.read(mc * 32)
    out = []
    for i in range(mc):
        a, sz, fo, _, _ = struct.unpack_from("<QQQII", raw, i * 32)
        out.append((a, sz, fo))
    return out


def parse_images(inos):
    main = inos[MAIN].open()
    main.seek(0, 2)
    msize = main.tell()
    main.seek(0)
    data = main.read()

    # global mappings
    gm = []
    maps_by_file = {}
    for nm, ino in inos.items():
        try:
            st = ino.open()
            maps = subcache_maps(st)
            maps_by_file[nm] = maps
            gm.extend((a, s) for a, s, _ in maps)
            st.close()
        except Exception:
            pass

    def is_vm(v):
        # binary search over sorted starts
        lo, hi = 0, len(gm) - 1
        # gm unsorted; do linear via any() but pre-sort for speed
        return any(a <= v < a + s for a, s in gm)

    # locate table: find an offset where vm@+0 validates and pathoff@+24 names a path
    def entry_ok(off):
        if off < 0 or off + 32 > len(data):
            return None
        vm = struct.unpack_from("<Q", data, off)[0]
        po = struct.unpack_from("<I", data, off + 24)[0]
        if not (0 < po < msize):
            return None
        e = data.find(b"\x00", po)
        if not (0 < e - po < 300):
            return None
        p = data[po:e]
        if p[:1] != b"/":
            return None
        if not is_vm(vm):
            return None
        return vm, p.decode("latin1")

    # known-good seed at 0x20008 (found empirically); walk back and forward
    seed = 0x20008
    assert entry_ok(seed), "seed invalid"
    start = seed
    while entry_ok(start - 32):
        start -= 32
    images = []
    off = start
    while True:
        e = entry_ok(off)
        if not e:
            break
        images.append((e[0], e[1]))
        off += 32
    main.close()
    images.sort()
    print("images parsed: %d  (from %#x to %#x)" % (len(images), start, off))
    return images, maps_by_file


def make_lookup(images):
    starts = [a for a, _ in images]

    def lookup(vm):
        lo, hi = 0, len(starts) - 1
        best = -1
        while lo <= hi:
            mid = (lo + hi) // 2
            if starts[mid] <= vm:
                best = mid
                lo = mid + 1
            else:
                hi = mid - 1
        if best >= 0:
            return images[best][1]
        return None
    return lookup


def main():
    fh, inos = load_all()
    images, maps_by_file = parse_images(inos)
    lookup = make_lookup(images)

    if len(sys.argv) >= 3 and sys.argv[1] == "--hits":
        # lines: "  <marker/url>  <file> @DECIMAL"
        pat = re.compile(r"^\s*(\S.*?)\s+(dyld_shared_cache_arm64e\S*)\s+@(\d+|0x[0-9a-fA-F]+)\s*$")
        counts = {}
        out_lines = []
        section = ""
        with open(sys.argv[2], encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("==="):
                    section = line.strip()
                    continue
                m = pat.match(line)
                if not m:
                    continue
                marker, nm, offs = m.group(1), m.group(2), m.group(3)
                off = int(offs, 16) if offs.startswith("0x") else int(offs)
                if nm not in maps_by_file:
                    continue
                vm = None
                for a, s, fo in maps_by_file[nm]:
                    if fo <= off < fo + s:
                        vm = a + (off - fo)
                        break
                img = lookup(vm) if vm is not None else None
                if img:
                    counts[img] = counts.get(img, 0) + 1
                    out_lines.append("%s | %s | %s @%d -> %s" % (section, marker, nm, off, img))
        with open(sys.argv[2] + ".attributed.txt", "w", encoding="utf-8") as f:
            f.write("\n".join(out_lines) + "\n")
        print("attributed %d hits -> %s.attributed.txt" % (len(out_lines), sys.argv[2]))
        for img, c in sorted(counts.items(), key=lambda x: -x[1])[:40]:
            print("  %5d  %s" % (c, img))
        return

    if len(sys.argv) >= 3:
        nm = sys.argv[1]
        for x in sys.argv[2:]:
            off = int(x, 0)
            vm = None
            for a, s, fo in maps_by_file.get(nm, []):
                if fo <= off < fo + s:
                    vm = a + (off - fo)
                    break
            print("%s @%#x -> vm %s -> %s" % (nm, off, hex(vm) if vm else "?",
                                              lookup(vm) if vm else None))
        return

    # stats: images per subcache
    per = {}
    for a, p in images:
        per.setdefault(p, 0)
    print("total images:", len(images))
    fh.close()


if __name__ == "__main__":
    main()
