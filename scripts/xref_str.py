"""Find ARM64 adrp+add references to a given virtual address in a Mach-O.

Used to locate which function emits a given __cstring (rizin's axt on strings
is unreliable here because the strings sit in __TEXT.__cstring and are loaded
via adrp/add immediate pairs).

Usage: python xref_str.py <binary> <hex_vmaddr> [context_bytes]
"""
import struct
import sys


def segments(d):
    ncmds = struct.unpack_from("<I", d, 16)[0]
    off = 32
    segs = []
    for _ in range(ncmds):
        cmd = struct.unpack_from("<I", d, off)[0]
        sz = struct.unpack_from("<I", d, off + 4)[0]
        if cmd == 0x19:  # LC_SEGMENT_64
            name = d[off + 8:off + 24].split(b"\x00")[0].decode()
            vmaddr = struct.unpack_from("<Q", d, off + 24)[0]
            vmsize = struct.unpack_from("<Q", d, off + 32)[0]
            fileoff = struct.unpack_from("<Q", d, off + 40)[0]
            filesize = struct.unpack_from("<Q", d, off + 48)[0]
            segs.append((name, vmaddr, vmsize, fileoff, filesize))
        off += sz
    return segs


def main():
    path = sys.argv[1]
    target = int(sys.argv[2], 16)
    ctx = int(sys.argv[3]) if len(sys.argv) > 3 else 400
    d = open(path, "rb").read()
    segs = segments(d)
    text = next(s for s in segs if s[0] == "__TEXT")
    _, vmaddr, vmsize, fileoff, filesize = text
    code = d[fileoff:fileoff + filesize]
    page = target & ~0xFFF
    low = target & 0xFFF
    print("target vm=0x%x page=0x%x low=0x%x" % (target, page, low))

    hits = []
    for i in range(0, len(code) - 8, 4):
        w = struct.unpack_from("<I", code, i)[0]
        # ADRP Xd, label : 1xx10000 immlo[30:29] immhi[23:5] Rd[4:0]
        if (w & 0x9F000000) == 0x90000000:
            rd = w & 0x1F
            immhi = (w >> 5) & 0x7FFFF
            immlo = (w >> 29) & 0x3
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= (1 << 21)
            pc_page = (vmaddr + i) & ~0xFFF
            adrp_page = pc_page + (imm << 12)
            if adrp_page != page:
                continue
            # look ahead for ADD Xd, Xn, #imm12
            for j in range(i + 4, min(i + 24, len(code) - 4), 4):
                w2 = struct.unpack_from("<I", code, j)[0]
                if (w2 & 0xFFC00000) == 0x91000000:  # ADD Xd,Xn,#imm12
                    rn = (w2 >> 5) & 0x1F
                    rd2 = w2 & 0x1F
                    imm12 = (w2 >> 10) & 0xFFF
                    if rn == rd and imm12 == low:
                        addr = vmaddr + i
                        hits.append((addr, vmaddr + j, rd, rd2))
                        break
    print("hits: %d" % len(hits))
    for a, b, rd, rd2 in hits:
        print("  adrp @0x%x (x%d) -> add @0x%x (x%d)" % (a, rd, b, rd2))


if __name__ == "__main__":
    main()
