"""lockdownd: decode SCV CFStrings, find enforce/SCV-helper callers,
find callers of handle_start_service(0x206b8) and writers of conn+0x20/+0x30."""
import struct

import capstone
import numpy as np

BIN = r"analysis\rootfs_extract\usr\libexec\lockdownd"
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
d = open(BIN, "rb").read()
TEXT_SIZE = 0xBC000


def cstr(f):
    e = d.find(b"\x00", f)
    return d[f:e]


def decode_cfstr(vm):
    f = vm - 0x100000000
    if not (0 <= f < len(d) - 24):
        return None
    buf = struct.unpack_from("<Q", d, f + 16)[0]
    bo = buf & 0xFFFFFFFF
    if 0 < bo < 0xBC000:
        s = cstr(bo)
        if s and all(32 <= c < 127 or c in (9, 10) for c in s[:100]):
            return s.decode()
    s = cstr(f)
    if s and len(s) > 2 and all(32 <= c < 127 for c in s[:100]):
        return s.decode()
    return None


# ---- 1. decode the CFStrings used by SCV gate ----
print("== SCV-related CFStrings ==")
for off, lab in (
    (0xCF5A0, "table[0] SCV store key"),
    (0xCF5C0, "table[1] SCV==this -> enforced"),
    (0xCF5E0, "table[2] SCV==this -> not enforced"),
    (0xCED40, "0x1e4c8 key A"),
    (0xCED60, "0x1e4c8 key B"),
    (0xCEDA0, "0x1e4c8 key C"),
):
    vm = 0x100000000 + off
    print("  %#x %-28s = %r" % (vm, lab, decode_cfstr(vm)))

# also dump all CFStrings in 0xcf500..0xcf700 to see neighbors
print("\n== CFString structs 0xcf560..0xcf660 ==")
for off in range(0xCF560, 0xCF660, 0x20):
    s = decode_cfstr(0x100000000 + off)
    print("  %#x %r" % (0x100000000 + off, s))

# ---- 2. code xrefs (adrp+add) to targets ----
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
# BL: 100101 imm26
is_bl = (arr & np.uint32(0xFC000000)) == np.uint32(0x94000000)
bl_imm = arr.astype(np.int64) & np.uint32(0x03FFFFFF)
bl_imm = np.where(bl_imm >= (1 << 25), bl_imm - (1 << 26), bl_imm)
bl_tgt = pc + (bl_imm << 2)


def str_xrefs(target_vm, window=6):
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


def bl_callers(target_vm):
    return [0x100000000 + int(rel[i]) for i in np.where(is_bl & (bl_tgt == np.int64(target_vm)))[0]]


def host_fn(addr):
    f = addr - 0x100000000
    best = 0
    for p in range(0, f, 4):
        if struct.unpack_from("<I", d, p)[0] == 0xD503237F:
            best = p
    return 0x100000000 + best


print("\n== bl callers ==")
for tgt, lab in (
    (0x10001E3F8, "enforce_fine_grained_entitlements"),
    (0x100028840, "helper(lockdown_query)"),
    (0x1000206B8, "handle_start_service_with_socket"),
    (0x10001FD04, "spawn_and_handle_checkin"),
    (0x10001E4C8, "fn@0x1e4c8 (SCV-adjacent?)"),
):
    cs = bl_callers(tgt)
    print("  %-38s callers: %s" % (lab, [(hex(c), hex(host_fn(c))) for c in cs]))

# ---- 3. find the string "we got a value for SCV" xrefs (already in 0x1e3f8) and
# the finegrained-get string xrefs ----
print("\n== finegrained / lockdown_query string xrefs ==")
for needle, lab in (
    (b"com.apple.private.lockdown.finegrained-get\x00", "finegrained-get"),
    (b"com.apple.private.lockdown.lockdown_query\x00", "lockdown_query-ent"),
    (b"SCVEnabled\x00", "SCVEnabled"),
    (b"SCVDisabled\x00", "SCVDisabled"),
    (b"SecureCopyValue\x00", "SecureCopyValue"),
    (b"ForceHeartbeat\x00", "ForceHeartbeat"),
):
    st = 0
    found = []
    while True:
        i = d.find(needle, st)
        if i < 0:
            break
        found.append(i)
        st = i + 1
    for i in found:
        xs = str_xrefs(0x100000000 + i)
        # CFString struct: buffer at +16 -> struct at i-16
        xs2 = str_xrefs(0x100000000 + i - 16) if i >= 16 else []
        print("  %-24s @%#x  xrefs(raw)=%s xrefs(cfstr)=%s" % (
            lab, i, [hex(x) for x in xs], [hex(x) for x in xs2]))
