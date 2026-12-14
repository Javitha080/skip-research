"""AVE2 NTL field: final verification.

1. b.hs targets of the 5 bounded checks -> where do they go?
2. strings used by the 5 log blocks (expression / message / line)
3. any remaining materialisation of the constant 0x768 (ADD32, MOVZ W/X)
   inside the kext, and what follows them
4. confirm the reject join returns -1001
"""
import struct

import capstone
import numpy as np

KC = r"analysis\kernelcache_release.bin"
TEXT_FILE = 0x1130000
TEXT_VM = 0xFFFFFFF008134000
TEXT_SIZE = 0x291C000
KEXT_LO = 0xFFFFFFF0083AF2A0
KEXT_HI = 0xFFFFFFF008583948
BIAS = 0xFFFFFFF000000000
# kext __TEXT (strings) mapping: kext vm 0x728ae50 <-> file 0x286e50
KTEXT_VM = 0xFFFFFFF00728AE50
KTEXT_FILE = 0x286E50

md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
d = open(KC, "rb").read()
code = d[TEXT_FILE : TEXT_FILE + TEXT_SIZE]
n = len(code) // 4
arr = np.frombuffer(code[: n * 4], dtype="<u4")
rel = np.arange(n, dtype=np.int64) * 4
vm_lo = TEXT_VM - BIAS + rel
in_kext = (vm_lo >= KEXT_LO - BIAS) & (vm_lo < KEXT_HI - BIAS)


def kstr(vm):
    f = vm - KTEXT_VM + KTEXT_FILE
    if not (0 <= f < len(d)):
        return "<oob>"
    e = d.find(b"\x00", f)
    s = d[f:e]
    try:
        return s.decode("ascii")
    except UnicodeDecodeError:
        return repr(s)


def dis(vm, before=0, after=12):
    f = vm - 0x7004000 - BIAS + 0  # placeholder, replaced below
    f = vm - (TEXT_VM - TEXT_FILE)
    s = max(0, f - before * 4)
    for ins in md.disasm(d[s : f + after * 4], s + (TEXT_VM - TEXT_FILE)):
        mark = " <== " if ins.address == vm else "     "
        print("%s%#014x  %-6s %s" % (mark, ins.address, ins.mnemonic, ins.op_str))


# ---- 1. checks and their b.hs targets -----------------------------------
imm12 = 0x768 >> 2
ldr_w = (arr & np.uint32(0xFFC00000)) == np.uint32(0xB9400000)
mask = ldr_w & (((arr >> 10) & np.uint32(0xFFF)) == np.uint32(imm12)) & in_kext
checks = []
for i in np.where(mask)[0]:
    i = int(i)
    for j in range(1, 8):
        w = int(arr[i + j])
        if (w & 0xFFC0001F) == 0x7100001F and ((w >> 10) & 0xFFF) == 8:
            for k in range(j + 1, j + 5):
                w2 = int(arr[i + k])
                if (w2 & 0xFF00001F) == 0x54000002:  # b.hs
                    imm19 = (w2 >> 5) & 0x7FFFF
                    if imm19 >= (1 << 18):
                        imm19 -= 1 << 19
                    tgt = TEXT_VM + int(rel[i + k]) + (imm19 << 2)
                    checks.append((TEXT_VM + int(rel[i]), tgt))
                    break
            break

print("== 1. checks: ldr + cmp8 + b.hs targets ==")
for c, t in checks:
    print("  check vm %#x -> b.hs target %#x" % (c, t))

# ---- 2. log block strings ------------------------------------------------
print()
print("== 2. log blocks: expression / message / line ==")
for i in np.where(mask)[0]:
    i = int(i)
    has_cmp = False
    for j in range(1, 8):
        w = int(arr[i + j])
        if (w & 0xFFC0001F) == 0x7100001F and ((w >> 10) & 0xFFF) == 8:
            has_cmp = True
            break
    if has_cmp:
        continue
    a = TEXT_VM + int(rel[i])
    # scan forward for adrp+add pairs and mov wN,#imm line numbers
    expr = msg = None
    line = None
    for j in range(1, 30):
        w = int(arr[i + j])
        # adrp xd, page
        if (w & 0x9F000000) == 0x90000000:
            immlo = (w >> 29) & 3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm >= (1 << 20):
                imm -= 1 << 21
            page = (TEXT_VM + int(rel[i + j])) & ~0xFFF
            adrp_vm = page + (imm << 12)
            # look for add xd, xd, #imm12 within next 3
            for m in range(1, 4):
                w2 = int(arr[i + j + m])
                if (w2 & 0xFFC00000) == 0x91000000 and (w2 & 0x1F) == (w & 0x1F):
                    add_imm = (w2 >> 10) & 0xFFF
                    s = kstr(adrp_vm + add_imm)
                    if len(s) > 3 and expr is None and ("NTL" in s or "<=" in s or "==" in s):
                        expr = s
                    elif len(s) > 5 and msg is None and "NTL" not in s and "<=" not in s:
                        if not s.startswith("%lld"):
                            msg = s
                    break
        # movz wN, #imm16 (line number)
        if (w & 0xFF80001F) == 0x52800000:
            imm16 = (w >> 5) & 0xFFFF
            if 100 < imm16 < 4000 and line is None:
                line = imm16
    print("  log vm %#x: line=%s expr=%r msg=%r" % (a, line, expr, msg))

# ---- 3. other materialisations of 0x768 in kext --------------------------
print()
print("== 3. other 0x768 constant materialisations in kext ==")
is_add32 = (arr & np.uint32(0xFF800000)) == np.uint32(0x11000000)
is_movz = ((arr & np.uint32(0xFF800000)) == np.uint32(0x52800000)) | (
    (arr & np.uint32(0xFF800000)) == np.uint32(0xD2800000)
)
imm16f = (arr >> 5) & np.uint32(0xFFFF)
sh = (arr >> 22) & np.uint32(1)
add_imm = (arr >> 10) & np.uint32(0xFFF)
for name, m in (
    ("ADD W", is_add32 & (sh == 0) & (add_imm == 0x768)),
    ("MOVZ W/X", is_movz & (imm16f == 0x768)),
):
    hits = np.where(m & in_kext)[0]
    print("  %s #0x768: %d" % (name, len(hits)))
    for i in list(hits)[:6]:
        i = int(i)
        a = TEXT_VM + int(rel[i])
        print("   -- vm %#x --" % a)
        s = max(0, i - 2)
        for ins in md.disasm(code[s * 4 : (i + 8) * 4], TEXT_VM + int(rel[s])):
            mark = " <== " if ins.address == a else "     "
            print("   %s%#014x  %-6s %s" % (mark, ins.address, ins.mnemonic, ins.op_str))

# ---- 4. reject join: -1001 ----------------------------------------------
print()
print("== 4. reject join 0x8420620 ==")
f = 0x8420620 - (TEXT_VM - TEXT_FILE)
for ins in md.disasm(d[f : f + 0x40], 0x8420620):
    print("  %#014x  %-6s %s" % (ins.address, ins.mnemonic, ins.op_str))
    if ins.mnemonic == "retab":
        break
