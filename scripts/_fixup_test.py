"""Parse LC_DYLD_CHAINED_FIXUPS of Setup to learn pointer format + decode rules."""
import struct
from pathlib import Path

RAW = Path(r"analysis\rootfs_extract\Applications\Setup.app\Setup").read_bytes()
ncmds = struct.unpack_from("<I", RAW, 16)[0]
o = 32
fix_off = fix_sz = None
SEGS = []
for _ in range(ncmds):
    cmd, sz = struct.unpack_from("<II", RAW, o)
    if cmd == 0x80000034:
        fix_off, fix_sz = struct.unpack_from("<II", RAW, o + 8)
    if cmd == 0x19:
        name = RAW[o + 8:o + 24].split(b"\x00")[0].decode()
        vm, vs, fo, fs = struct.unpack_from("<QQQQ", RAW, o + 24)
        SEGS.append((name, vm, vs, fo, fs))
    o += sz

print("fixups off=%#x size=%#x" % (fix_off, fix_sz))
hdr = RAW[fix_off:fix_off + 28]
ver, starts_off, imports_off, symbols_off, imports_count, imports_fmt, symbols_fmt = \
    struct.unpack_from("<IIIIIII", RAW, fix_off)
print("version=%d starts=%#x imports=%#x symbols=%#x imports_count=%d ifmt=%d sfmt=%d"
      % (ver, starts_off, imports_off, symbols_off, imports_count, imports_fmt, symbols_fmt))

base = fix_off + starts_off
seg_count = struct.unpack_from("<I", RAW, base)[0]
print("seg_count", seg_count)
for i in range(seg_count):
    info_off = struct.unpack_from("<I", RAW, base + 4 + i * 4)[0]
    if info_off == 0:
        print("  seg %d: no chain" % i)
        continue
    s = base + info_off
    size, page_size, pointer_format, segment_offset, max_valid_pointer, page_count = \
        struct.unpack_from("<IHHIIH", RAW, s)
    print("  seg %d (%s): size=%#x page=%#x fmt=%#x segoff=%#x maxvp=%#x npages=%d"
          % (i, SEGS[i][0] if i < len(SEGS) else "?", size, page_size, pointer_format,
             segment_offset, max_valid_pointer, page_count))
    # dyld_chained_starts_in_segment: uint32 size; uint16 page_size; uint16 pointer_format;
    # uint32 segment_offset; uint32 max_valid_pointer; uint16 page_count; uint16 page_start[];
    pc = page_count
    starts = struct.unpack_from("<%dH" % pc, RAW, s + 18)
    print("     page_start[0:6]:", [hex(x) for x in starts[:6]])
    # walk chain of page 0
    if starts[0] != 0xFFFF:
        off = starts[0]
        step = 0
        while True:
            addr = SEGS[i][1] + off
            foff = SEGS[i][3] + off
            v = struct.unpack_from("<Q", RAW, foff)[0]
            nxt = (v >> 51) & 0x7FF
            auth = v >> 63
            bind = (v >> 62) & 1
            if auth:
                tgt = v & 0xFFFFFFFF
                div = (v >> 32) & 0xFFFF
                key = (v >> 49) & 3
                addrv = (v >> 48) & 1
                print("     [%d] va=%x raw=%016x AUTH target_off=%x div=%#x key=%d addrdiv=%d next=%d bind=%d"
                      % (step, addr, v, tgt, div, key, addrv, nxt, bind))
            else:
                tgt = v & 0x7FFFFFFFFFF
                high8 = (v >> 43) & 0xFF
                print("     [%d] va=%x raw=%016x PLAIN target=%x high8=%#x next=%d bind=%d"
                      % (step, addr, v, tgt, high8, nxt, bind))
            step += 1
            if nxt == 0 or step > 12:
                break
            off += nxt * 8
