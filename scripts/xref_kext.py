"""Locate the enclosing mach-o for a string in a kernel collection, then run
ADRP+ADD xref scan with that mach-o's own segment vmaddrs."""
import struct

MH_MAGIC = 0xFEEDFACF
LC_SEGMENT_64 = 0x19


def parse_header(data, base):
    magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, _ = \
        struct.unpack_from("<IiiIIIII", data, base)
    segs = []
    off = base + 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == LC_SEGMENT_64:
            segname = data[off + 8:off + 24].split(b"\x00")[0].decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from(
                "<QQQQ", data, off + 24)
            segs.append((segname, vmaddr, vmsize, fileoff, filesize))
        off += cmdsize
    return segs


def enclosing_macho(data, target_off):
    # scan backwards for mach-o magic at page-aligned positions
    start = (target_off & ~0xFFF)
    while start >= 0:
        if struct.unpack_from("<I", data, start)[0] == MH_MAGIC:
            try:
                segs = parse_header(data, start)
                # sanity: does target fall inside one of its file ranges?
                for name, vm, vs, fo, fs in segs:
                    # fileoff in kext header is relative to kext base
                    if fo <= (target_off - start) < fo + fs:
                        return start, segs
            except Exception:
                pass
        start -= 0x1000
    return None, None


def xrefs(data, macho_base, segs, str_fileoff):
    rel_str = str_fileoff - macho_base
    tv = None
    for name, vm, vs, fo, fs in segs:
        if fo <= rel_str < fo + fs:
            tv = vm + (rel_str - fo)
            break
    if tv is None:
        return None, []
    page = tv & ~0xFFF
    off_in_page = tv & 0xFFF
    hits = []
    for name, vm, vs, fo, fs in segs:
        if fs == 0 or fs > 40 * 1024 * 1024:
            continue
        for rel in range(0, fs - 4, 4):
            f = macho_base + fo + rel
            if f + 4 > len(data):
                break
            w = struct.unpack_from("<I", data, f)[0]
            if (w & 0x9F000000) != 0x90000000:
                continue
            immlo = (w >> 29) & 0x3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= (1 << 21)
            pc = vm + rel
            tgt = ((pc & ~0xFFF) + (imm << 12)) & ((1 << 64) - 1)
            if tgt != page:
                continue
            rd = w & 0x1F
            for k in range(1, 8):
                g = f + 4 * k
                w2 = struct.unpack_from("<I", data, g)[0]
                if (w2 & 0xFFC00000) != 0x91000000:
                    continue
                imm12 = (w2 >> 10) & 0xFFF
                rn = (w2 >> 5) & 0x1F
                if rn == rd and imm12 == off_in_page:
                    hits.append((f, g))
                    break
    return tv, hits


data = open(r"analysis\kernelcache_release.bin", "rb").read()
probes = {
    "fm-activation-locked": 0x0B0B72,
    "fm-account-masked": 0x0B0B60,
    "fm-spkeys": 0x0B0B87,
    "backlight-level": 0x0B0BE2,
    "com.apple.System.boot-nonce": 0x0B07A1,
    "security-password": 0x0B0BB6,
}
# find enclosing mach-o first (page containing 0xb0b72)
base, segs = enclosing_macho(data, 0x0B0B72)
print("enclosing mach-o base: %s" % (hex(base) if base else None))
if base:
    print("segments:")
    for s in segs:
        print("   %-20s vm=0x%016x vs=0x%x fileoff=0x%x filesize=0x%x"
              % (s[0], s[1], s[2], s[3], s[4]))
    for name, off in probes.items():
        tv, hits = xrefs(data, base, segs, off)
        print("%-36s vm=%s xrefs=%d %s"
              % (name, hex(tv) if tv else None, len(hits),
                 [(hex(a), hex(b)) for a, b in hits[:6]]))
