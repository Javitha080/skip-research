"""Validate xref scanner on known strings; look for absolute pointer-table
references to fm-activation-locked in kernelcache and iBoot."""
import struct

def adrp_add_xrefs(data, str_off):
    page = str_off & ~0xFFF
    off_in_page = str_off & 0xFFF
    n = len(data)
    hits = []
    for f in range(0, n - 4, 4):
        w = struct.unpack_from("<I", data, f)[0]
        if (w & 0x9F000000) != 0x90000000:
            continue
        immlo = (w >> 29) & 0x3
        immhi = (w >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= (1 << 21)
        target = ((f & ~0xFFF) + (imm << 12)) & ((1 << 64) - 1)
        if target != page:
            continue
        rd = w & 0x1F
        for k in range(1, 8):
            g = f + 4 * k
            if g + 4 > n:
                break
            w2 = struct.unpack_from("<I", data, g)[0]
            if (w2 & 0xFFC00000) != 0x91000000:
                continue
            imm12 = (w2 >> 10) & 0xFFF
            rn = (w2 >> 5) & 0x1F
            if rn == rd and imm12 == off_in_page:
                hits.append((f, g))
                break
    return hits


def pointer_hits(data, str_off, bases):
    out = {}
    for b in bases:
        val = (b + str_off) & ((1 << 64) - 1)
        pat = struct.pack("<Q", val)
        offs = []
        start = 0
        while True:
            i = data.find(pat, start)
            if i < 0:
                break
            offs.append(i)
            start = i + 1
        if offs:
            out[hex(b)] = offs
    return out


for label, path, probes in [
    ("kernelcache.release", r"analysis\kernelcache_release.bin",
     {"boot-nonce(com.apple.System.boot-nonce)": 0x0B07A1,
      "fm-activation-locked": 0x0B0B72,
      "backlight-level": 0x0B0BE2,
      "security-password": 0x0B0BB6}),
    ("iBoot", r"analysis\iboot.bin",
     {"fm-activation-locked": 0x2104C1,
      "ownership-warning": 0x2104EC,
      "com.apple.System.boot-nonce": 0x210890}),
]:
    data = open(path, "rb").read()
    print("=" * 70)
    print(label)
    for name, off in probes.items():
        h = adrp_add_xrefs(data, off)
        print("  %-42s adrp+add xrefs: %d %s" % (name, len(h), h[:4]))

# pointer-table search: try common bases
kc = open(r"analysis\kernelcache_release.bin", "rb").read()
print("=" * 70)
print("kernelcache pointer-table probe for fm-activation-locked (0xb0b72)")
print(pointer_hits(kc, 0x0B0B72,
                   [0xFFFFFFF007000000, 0xFFFFFFF007000000 - 0x8000000,
                    0xFFFFFFF007100000, 0xFFFFFFF007200000,
                    0xFFFFFFF007400000, 0xFFFFFFF007800000]))

ib = open(r"analysis\iboot.bin", "rb").read()
print("=" * 70)
print("iBoot pointer-table probe (string offs 0x2104c1 etc.)")
# iBoot load bases vary; probe low-32-bit equality too: search 8-byte values
# whose low 32 bits equal the string offset (base0) or offset+common bases
val = 0x2104C1
pat = struct.pack("<I", val)
offs = []
start = 0
while True:
    i = ib.find(pat, start)
    if i < 0:
        break
    if i % 8 == 0:
        q = struct.unpack_from("<Q", ib, i)[0]
        offs.append((hex(i), hex(q)))
    start = i + 1
print("  8-byte-aligned dwords == 0x2104c1:", offs[:20])
