"""Single-pass ADRP+ADD xref scan over a mach-o (KC-aware), all probes at once."""
import struct
import sys

MH_MAGIC = 0xFEEDFACF
LC_SEGMENT_64 = 0x19


def parse_header(data, base):
    ncmds = struct.unpack_from("<I", data, base + 16)[0]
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
    start = target_off & ~0xFFF
    while start >= 0:
        if struct.unpack_from("<I", data, start)[0] == MH_MAGIC:
            try:
                segs = parse_header(data, start)
                for name, vm, vs, fo, fs in segs:
                    if fo <= (target_off - start) < fo + fs:
                        return start, segs
            except Exception:
                pass
        start -= 0x1000
    return None, None


def scan(data, macho_base, segs, probes):
    # probes: dict name -> absolute file offset
    # compute runtime addr of each probe
    tv = {}
    for name, fo in probes.items():
        rel = fo - macho_base
        for sname, vm, vs, sfo, sfs in segs:
            if sfo <= rel < sfo + sfs:
                tv[name] = vm + (rel - sfo)
                break
    # single pass: collect ADRP instructions
    adrps = []  # (abs_fileoff, rd, target_runtime)
    for sname, vm, vs, sfo, sfs in segs:
        if sfs == 0 or sfs > 50 * 1024 * 1024:
            continue
        end = min(macho_base + sfo + sfs, len(data))
        for rel in range(0, max(0, end - (macho_base + sfo)) - 4, 4):
            f = macho_base + sfo + rel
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
            adrps.append((f, w & 0x1F, tgt))
    print("collected %d ADRP instructions" % len(adrps))
    page_map = {}
    for f, rd, tgt in adrps:
        page_map.setdefault(tgt & ~0xFFF, []).append((f, rd))
    results = {}
    for name in probes:
        t = tv.get(name)
        if t is None:
            results[name] = (None, [])
            continue
        page = t & ~0xFFF
        offp = t & 0xFFF
        hits = []
        for f, rd in page_map.get(page, []):
            for k in range(1, 8):
                g = f + 4 * k
                w2 = struct.unpack_from("<I", data, g)[0]
                if (w2 & 0xFFC00000) != 0x91000000:
                    continue
                imm12 = (w2 >> 10) & 0xFFF
                rn = (w2 >> 5) & 0x1F
                if rn == rd and imm12 == offp:
                    hits.append((f, g))
                    break
        results[name] = (t, hits)
    return results


def main():
    which = sys.argv[1] if len(sys.argv) > 1 else "kc"
    if which == "kc":
        data = open(r"analysis\kernelcache_release.bin", "rb").read()
        probes = {
            "fm-activation-locked": 0x0B0B72,
            "fm-account-masked": 0x0B0B60,
            "fm-spkeys": 0x0B0B87,
            "backlight-level": 0x0B0BE2,
            "com.apple.System.boot-nonce": 0x0B07A1,
            "security-password": 0x0B0BB6,
            "ownership-warning": None,
        }
        probes = {k: v for k, v in probes.items() if v is not None}
    else:
        data = open(r"analysis\iboot.bin", "rb").read()
        probes = {
            "fm-activation-locked": 0x2104C1,
            "fm-account-masked": 0x2104AF,
            "ownership-warning": 0x2104EC,
            "com.apple.System.boot-nonce": 0x210890,
            "battery-health": 0x2104A0,
        }
    base, segs = enclosing_macho(data, list(probes.values())[0])
    if base is None:
        # raw image: identity from 0 with a synthetic single segment
        print("no mach-o header; using identity mapping from 0")
        segs = [("raw", 0, len(data), 0, len(data))]
        base = 0
    else:
        print("enclosing mach-o @ %s" % hex(base))
        for s in segs:
            print("   %-20s vm=0x%016x vs=0x%x fileoff=0x%x size=0x%x"
                  % (s[0], s[1], s[2], s[3], s[4]))
    res = scan(data, base, segs, probes)
    for name, (t, hits) in res.items():
        print("%-36s vm=%s xrefs=%d %s"
              % (name, hex(t) if t is not None else None, len(hits),
                 [(hex(a), hex(b)) for a, b in hits[:8]]))


if __name__ == "__main__":
    main()
