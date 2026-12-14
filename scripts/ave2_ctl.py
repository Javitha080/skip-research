"""AppleAVE2 kext-scoped audit of the NTL field (+0x768).

KC mapping (from header): __TEXT_EXEC vm=0xfffffff008134000 fileoff=0x1130000
-> vm = file + 0x7004000.
AppleAVE2 __TEXT_EXEC: file 0x13ab2a0 size 0x1d46a8 -> vm 0x83af2a0..0x8583948.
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
FIELD = 0x768
BIAS = 0xFFFFFFF000000000

md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
d = open(KC, "rb").read()
code = d[TEXT_FILE : TEXT_FILE + TEXT_SIZE]
n = len(code) // 4
arr = np.frombuffer(code[: n * 4], dtype="<u4")
rel = np.arange(n, dtype=np.int64) * 4
vm_lo = TEXT_VM - BIAS + rel  # unbiased for numpy compares
in_kext = (vm_lo >= KEXT_LO - BIAS) & (vm_lo < KEXT_HI - BIAS)


def ctx(i, before=6, after=14, mark_at=None):
    s = max(0, i - before)
    for ins in md.disasm(code[s * 4 : (i + after) * 4], TEXT_VM + int(rel[s])):
        mark = " <== " if ins.address == mark_at else "     "
        print("%s%#014x  %-6s %s" % (mark, ins.address, ins.mnemonic, ins.op_str))


# ---- 1. direct word loads of the field, kext-scoped ----------------------
imm12 = FIELD >> 2
ldr_w = (arr & np.uint32(0xFFC00000)) == np.uint32(0xB9400000)
mask = ldr_w & (((arr >> 10) & np.uint32(0xFFF)) == np.uint32(imm12)) & in_kext
idx = np.where(mask)[0]
print("== direct LDR W,[Xn,#0x768] inside AppleAVE2: %d ==" % len(idx))
for i in idx:
    i = int(i)
    a = TEXT_VM + int(rel[i])
    # bounded = cmp wN,#8 / b.hs (or subs-based cmp) within next 8 instrs
    bounded = "-"
    for j in range(1, 9):
        if i + j >= n:
            break
        w = int(arr[i + j])
        if (w & 0xFFC0001F) == 0x7100001F and ((w >> 10) & 0xFFF) == 8:
            for k in range(j + 1, j + 5):
                if i + k >= n:
                    break
                w2 = int(arr[i + k])
                if (w2 & 0xFF00001F) == 0x54000002:
                    bounded = "cmp8+b.hs@%#x" % (TEXT_VM + int(rel[i + k]))
                    break
                if (w2 & 0xFFC00000) in (0x1A800000, 0x9A800000):
                    bounded = "cmp8+csel@%#x" % (TEXT_VM + int(rel[i + k]))
                    break
            break
    print("  vm %#014x  %s" % (a, bounded))

# ---- 2. unbounded sites: full context -----------------------------------
print()
print("== context of the 5 sites with no adjacent cmp8 ==")
for i in idx:
    i = int(i)
    has_cmp = False
    for j in range(1, 9):
        if i + j >= n:
            break
        w = int(arr[i + j])
        if (w & 0xFFC0001F) == 0x7100001F and ((w >> 10) & 0xFFF) == 8:
            has_cmp = True
            break
    if has_cmp:
        continue
    a = TEXT_VM + int(rel[i])
    print()
    print("-- vm %#014x --" % a)
    ctx(i, before=10, after=22, mark_at=a)

# ---- 3. ADD Xn,#0x768 with data base, kext-scoped ------------------------
is_add64 = (arr & np.uint32(0xFF800000)) == np.uint32(0x91000000)
sh = (arr >> 22) & np.uint32(1)
add_imm = (arr >> 10) & np.uint32(0xFFF)
add_mask = is_add64 & (sh == 0) & (add_imm == np.uint32(FIELD)) & in_kext
genuine = []
for i in np.where(add_mask)[0]:
    i = int(i)
    if i > 0:
        prev = int(arr[i - 1])
        rn = (int(arr[i]) >> 5) & 0x1F
        if (prev & 0x9F000000) == 0x90000000 and (prev & 0x1F) == rn:
            continue
    genuine.append(i)
print()
print("== ADD Xn,#0x768 (data base) inside AppleAVE2: %d ==" % len(genuine))
for i in genuine:
    a = TEXT_VM + int(rel[i])
    w = int(arr[i])
    rd, rn = w & 0x1F, (w >> 5) & 0x1F
    print()
    print("-- vm %#014x : x%d = x%d + 0x768 --" % (a, rd, rn))
    ctx(i, before=4, after=14, mark_at=a)
