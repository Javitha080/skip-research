"""mach-o aware ARM64 ADRP+ADD xref scanner.

Parses segment load commands to map file offsets <-> runtime addresses, then
finds ADRP+ADD pairs whose computed string address equals the target string.
"""
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19


def parse_segments(data):
    magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, _ = \
        struct.unpack_from("<IiiIIIII", data, 0)
    if magic != MH_MAGIC_64:
        raise ValueError("not mach-o64: %08x" % magic)
    segs = []
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == LC_SEGMENT_64:
            segname = data[off + 8:off + 24].split(b"\x00")[0].decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from(
                "<QQQQ", data, off + 24)
            segs.append((segname, vmaddr, vmsize, fileoff, filesize))
        off += cmdsize
    return segs


def f2v(segs, f):
    for name, vm, vs, fo, fs in segs:
        if fo <= f < fo + fs:
            return vm + (f - fo)
    return None


def v2f(segs, v):
    for name, vm, vs, fo, fs in segs:
        if vm <= v < vm + vs:
            return fo + (v - vm)
    return None


def find_xrefs(data, segs, target_fileoff, label):
    tv = f2v(segs, target_fileoff)
    if tv is None:
        print("%s: target 0x%x not in any segment" % (label, target_fileoff))
        return []
    page = tv & ~0xFFF
    off_in_page = tv & 0xFFF
    hits = []
    # restrict scanning to executable segments
    exec_segs = [s for s in segs if s[4] > 0]
    for name, vm, vs, fo, fs in exec_segs:
        # only scan likely text segments (skip huge data)
        if fs > 40 * 1024 * 1024:
            continue
        for rel in range(0, fs - 4, 4):
            f = fo + rel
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
                    hits.append((f, g, vm + rel - fo))
                    break
    print("%s: %d xref(s) to fileoff 0x%x (vm 0x%x)"
          % (label, len(hits), target_fileoff, tv))
    for f, g, _ in hits[:20]:
        print("    adrp@file 0x%x  add@file 0x%x" % (f, g))
    return hits


def main():
    for label, path, probes in [
        ("iBoot", r"analysis\iboot.bin",
         {"fm-activation-locked": 0x2104C1,
          "fm-account-masked": 0x2104AF,
          "ownership-warning": 0x2104EC,
          "com.apple.System.boot-nonce": 0x210890}),
        ("kernelcache.release", r"analysis\kernelcache_release.bin",
         {"fm-activation-locked": 0x0B0B72,
          "fm-account-masked": 0x0B0B60,
          "backlight-level": 0x0B0BE2,
          "com.apple.System.boot-nonce": 0x0B07A1,
          "security-password": 0x0B0BB6}),
    ]:
        data = open(path, "rb").read()
        segs = parse_segments(data)
        print("=" * 76)
        print("%s segments:" % label)
        for s in segs:
            print("   %-20s vm=0x%016x vs=0x%x fileoff=0x%x filesize=0x%x"
                  % s)
        for name, off in probes.items():
            find_xrefs(data, segs, off, "%s / %s" % (label, name))


if __name__ == "__main__":
    main()
