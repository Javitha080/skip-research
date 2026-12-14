"""lockdownd: find the AllowUnactivatedService gate and its activation check."""
import struct

import capstone
import numpy as np

BIN = r"analysis\rootfs_extract\usr\libexec\lockdownd"
TEXT_SIZE = 0xBC000
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
d = open(BIN, "rb").read()

# 1. locate "AllowUnactivatedService" cstring
needle = b"AllowUnactivatedService\x00"
offs = []
st = 0
while True:
    i = d.find(needle, st)
    if i < 0:
        break
    offs.append(i)
    st = i + 1
print("AllowUnactivatedService at:", [hex(o) for o in offs])
# also activation-state strings
for s in (b"ActivationState", b"Unactivated", b"Activated", b"BrickState"):
    o = d.find(s + b"\x00")
    print("%-16s at %s" % (s.decode(), hex(o) if o >= 0 else "-"))

# 2. code xrefs: adrp+add (as raw string) and adrp+ldrx via CFString slots
code = d[:TEXT_SIZE]
n = TEXT_SIZE // 4
arr = np.frombuffer(code[: n * 4], dtype="<u4")
rel = np.arange(n, dtype=np.int64) * 4
pc = 0x100000000 + rel
is_adrp = (arr & np.uint32(0x9F000000)) == np.uint32(0x90000000)
a_lo = ((arr >> 29) & 3).astype(np.int64)
a_hi = ((arr >> 5) & 0x7FFFF).astype(np.int64)
a_imm = (a_hi << 2) | a_lo
a_imm = np.where(a_imm >= (1 << 20), a_imm - (1 << 21), a_imm)
adrp_tgt = (pc & ~np.int64(0xFFF)) + (a_imm << 12)
is_add = (arr & np.uint32(0xFFC00000)) == np.uint32(0x91000000)
add_imm = (arr >> 10) & np.uint32(0xFFF)


def xrefs(target_vm, window=6):
    page = target_vm & ~0xFFF
    o = target_vm - page
    out = []
    for i in np.where(is_adrp & (adrp_tgt == np.int64(page)))[0]:
        i = int(i)
        rd = int(arr[i]) & 0x1F
        for j in range(1, window):
            if i + j >= n:
                break
            w = int(arr[i + j])
            if (w & 0xFFC00000) == 0x91000000 and (w & 0x1F) == rd and ((w >> 5) & 0x1F) == rd:
                if int(add_imm[i + j]) == o:
                    out.append(0x100000000 + int(rel[i]))
                    break
    return out


for o in offs:
    vm = 0x100000000 + o
    print("raw-string xrefs @%#x: %s" % (vm, [hex(x) for x in xrefs(vm)]))

# 3. CFString struct: buffer field (3rd Q) == string vm; struct at slot-16
for o in offs:
    pat = struct.pack("<Q", 0x100000000 + o)
    st = 0
    while True:
        i = d.find(pat, st)
        if i < 0:
            break
        st = i + 1
        if i % 8 or i < 16:
            continue
        struct_off = i - 16
        print("CFString @file %#x (buffer slot %#x) -> xrefs: %s" % (
            struct_off, i, [hex(x) for x in xrefs(0x100000000 + struct_off)]))
