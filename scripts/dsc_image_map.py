"""Map (subcache file, file-offset) -> owning dyld image name.

Parses dyld_cache_header: mappingOffset@16/mappingCount@20 for file->vm,
imagesTextOffset@0x88/imagesTextCount@0x90 (u64) for the image table
(falls back to imagesOffsetOld@24/imagesCountOld@28, u32).

Usage:
  python dsc_image_map.py                # dump image table stats for each subcache
  python dsc_image_map.py FILE OFF...    # attribute offsets in FILE
"""
import struct
import sys

from dissect.apfs import APFS

DMG = r"D:\ios27\SystemOS_141-08646-234.dmg"
CACHE_DIR = ("System", "Library", "Caches", "com.apple.dyld")


def open_cache_files():
    fh = open(DMG, "rb")
    apfs = APFS(fh)
    node = apfs.volumes[0].root
    for part in CACHE_DIR:
        node = node.get(part).inode
    files = {}
    for de in node.iterdir():
        if de.is_file() and de.name.startswith("dyld_shared_cache"):
            files[de.name] = de.inode
    return fh, files


def read_header(st, size):
    hdr = st.read(0x1000)
    mapping_off = struct.unpack_from("<I", hdr, 16)[0]
    mapping_cnt = struct.unpack_from("<I", hdr, 20)[0]
    if not (0x40 <= mapping_off < 0x10000 and 1 <= mapping_cnt <= 64):
        raise ValueError("bad mapping table")
    st.seek(mapping_off)
    raw = st.read(mapping_cnt * 32)
    maps = []
    for i in range(mapping_cnt):
        addr, sz, foff, maxp, initp = struct.unpack_from("<QQQII", raw, i * 32)
        maps.append((addr, sz, foff))
    return hdr, maps


def parse_images(st, hdr, maps, size):
    # candidate image tables
    cands = []
    ito, itc = struct.unpack_from("<QQ", hdr, 0x88)   # imagesTextOffset/Count
    if 0 < itc < 100000:
        cands.append((ito, itc, 40))                 # dyld_cache_image_text_info
    io, ic = struct.unpack_from("<II", hdr, 24)      # imagesOffsetOld/CountOld
    if 0 < ic < 100000:
        cands.append((io, ic, 40))                   # dyld_cache_image_info
    seen = set()
    for off, cnt, esz in cands:
        if (off, cnt, esz) in seen:
            continue
        seen.add((off, cnt, esz))
        if off + cnt * esz > size:
            continue
        st.seek(off)
        raw = st.read(cnt * esz)
        images = []
        ok = True
        for i in range(cnt):
            addr, sz, modt, ino, pathoff = struct.unpack_from("<QQQQI", raw, i * 40)
            if not any(a <= addr < a + s for a, s, _ in maps):
                ok = False
                break
            if pathoff >= size:
                ok = False
                break
            st.seek(pathoff)
            p = st.read(400)
            e = p.find(b"\x00")
            path = p[:e].decode("latin1") if 0 < e < 400 else ""
            if not path.startswith("/"):
                ok = False
                break
            images.append((addr, sz, path))
        if ok and images:
            return images
    return None


def make_lookup(images):
    imgs = sorted(images)

    def lookup(vm):
        lo, hi = 0, len(imgs) - 1
        best = None
        while lo <= hi:
            mid = (lo + hi) // 2
            if imgs[mid][0] <= vm:
                best = imgs[mid]
                lo = mid + 1
            else:
                hi = mid - 1
        if best and vm < best[0] + best[1]:
            return best[2]
        return None
    return lookup


def main():
    fh, files = open_cache_files()
    names = sorted(files)
    if len(sys.argv) >= 3:
        target_file = sys.argv[1]
        offs = [int(x) for x in sys.argv[2:]]
        names = [target_file]
    else:
        offs = None

    for name in names:
        st = files[name].open()
        st.seek(0, 2)
        size = st.tell()
        st.seek(0)
        try:
            hdr, maps = read_header(st, size)
        except Exception as e:
            print("%-40s header fail: %s" % (name, e))
            st.close()
            continue
        images = parse_images(st, hdr, maps, size)
        if not images:
            print("%-40s no image table (maps=%d)" % (name, len(maps)))
            st.close()
            continue
        print("%-40s %d images, %d mappings" % (name, len(images), len(maps)))
        if offs:
            lookup = make_lookup(images)
            for off in offs:
                vm = None
                for addr, sz, foff in maps:
                    if foff <= off < foff + sz:
                        vm = addr + (off - foff)
                        break
                img = lookup(vm) if vm is not None else None
                print("  off %#x -> vm %s -> %s" % (off, hex(vm) if vm else "?", img))
        st.close()
    fh.close()


if __name__ == "__main__":
    main()
