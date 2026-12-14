"""1. Find every extracted rootfs file containing fm-activation-locked / related.
2. ARM64 ADRP+ADD xref scan: who references 'fm-activation-locked' in iBoot
   and kernelcache.release (file-offset based, base cancels for page-aligned base).
"""
import os
import re
import struct

NEEDLES = [b"fm-activation-locked", b"fm-spkeys", b"fm-spstatus",
           b"fm-account-masked", b"ActivationLock", b"activationlocked"]

# ---------- 1. rootfs scan ----------
print("=" * 78)
print("ROOTFS SCAN")
root = r"analysis\rootfs_extract"
for dirpath, dirnames, filenames in os.walk(root):
    for fn in filenames:
        p = os.path.join(dirpath, fn)
        try:
            sz = os.path.getsize(p)
            if sz > 60 * 1024 * 1024:
                continue
            with open(p, "rb") as f:
                data = f.read()
        except OSError:
            continue
        hits = [n.decode() for n in NEEDLES if n in data]
        if hits:
            print("  %s (%d bytes): %s" % (p, sz, ", ".join(hits)))

# ---------- 2. xref scan ----------
def scan_xrefs(path, label, str_off):
    data = open(path, "rb").read()
    page = str_off & ~0xFFF
    off_in_page = str_off & 0xFFF
    n = len(data)
    hits = []
    # scan4-byte aligned instructions for ADRP (op 1xx10000 immlo..)
    for f in range(0, n - 4, 4):
        w = struct.unpack_from("<I", data, f)[0]
        # ADRP: bits31 = immlo[1], bits 28..24 == 10000 (op=1 => bit31 part of immlo)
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
        # look ahead up to 6 instructions for ADD immediate Xd, Xn, #imm12
        for k in range(1, 7):
            g = f + 4 * k
            if g + 4 > n:
                break
            w2 = struct.unpack_from("<I", data, g)[0]
            if (w2 & 0xFFC00000) != 0x91000000:  # ADD Xd,Xn,#imm12 (64-bit, sh=0)
                continue
            imm12 = (w2 >> 10) & 0xFFF
            rn = (w2 >> 5) & 0x1F
            rd2 = w2 & 0x1F
            if rn == rd and imm12 == off_in_page:
                hits.append((f, g, rd, rd2))
                break
            # also allow MOV via ADD Xd, XZR? skip
    print("-" * 70)
    print("%s: %d candidate ADRP+ADD xref(s) to 0x%x" % (label, len(hits), str_off))
    for f, g, rn, rd in hits[:20]:
        print("    adrp@0x%x -> add@0x%x (x%d -> x%d)" % (f, g, rn, rd))
    return hits


print("=" * 78)
print("XREF SCAN")
scan_xrefs(r"analysis\iboot.bin", "iBoot", 0x2104C1)
scan_xrefs(r"analysis\kernelcache_release.bin", "kernelcache.release", 0x0B0B72)
