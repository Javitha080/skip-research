"""lockdownd string-reference resolver, take 2.

Find any8-byte-aligned Q in __DATA/__DATA_CONST whose low32 == string file
offset (vm base is exactly 4GB, so low32(vm) == file offset), then find
code xrefs (adrp+add / adr) to those pointer slots.
"""
import struct

import capstone
import numpy as np

BIN = r"analysis\rootfs_extract\usr\libexec\lockdownd"
TEXT_SIZE = 0xBC000
DATA_RANGES = [(0xBC000, 0xD4000), (0xD4000, 0xD8000)]
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
d = open(BIN, "rb").read()

STRINGS = {
    0xA0698: "not_within_session",
    0xA06EC: "com.apple.afc",
    0xA06FA: "com.apple.afc.unrestricted",
    0xA0715: "installation_proxy",
    0xA0739: "file_relay",
    0xA0755: "FactoryServices",
    0xA05E1: "insecure_notification_proxy",
    0xA060E: "preboardservice_v2",
    0xA062B: "not_unlocked_since_boot",
    0xA0675: "attempting_to_spawn",
    0xA0559: "Failed_to_start_service",
    0xA064B: "not_unlocked_within_time",
    0xA05B9: "did_not_specify_service",
    0xA04EA: "handle_start_service",
}

# code-side scanners (whole __TEXT)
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
is_adr = (arr & np.uint32(0x9F000000)) == np.uint32(0x10000000)
adr_tgt = pc + np.where(a_imm >= (1 << 20), a_imm - (1 << 21), a_imm)  # reuse


def code_xrefs(target_vm, window=6):
    """adrp+add and adr xrefs to a vm address."""
    out = []
    page = target_vm & ~0xFFF
    o = target_vm - page
    for i in np.where(is_adrp & (adrp_tgt == np.int64(page)))[0]:
        i = int(i)
        for j in range(1, window):
            if i + j < n and is_add[i + j] and int(add_imm[i + j]) == o:
                if ((int(arr[i + j])) & 0x1F) == ((int(arr[i])) & 0x1F):
                    out.append(("adrp+add", 0x100000000 + int(rel[i])))
                    break
    for i in np.where(is_adr & (adr_tgt == np.int64(target_vm)))[0]:
        out.append(("adr", 0x100000000 + int(rel[int(i)])))
    return out


for off, lab in STRINGS.items():
    # find pointer slots in data with low32 == off
    slots = []
    for lo, hi in DATA_RANGES:
        for a in range(lo, hi - 7, 8):
            q = struct.unpack_from("<Q", d, a)[0]
            if (q & 0xFFFFFFFF) == off and q != off:
                slots.append((a, q))
    print("%-26s file=%#x  data-slots: %s" % (
        lab, off, ["%#x(q=%#x)" % (s[0], s[1]) for s in slots[:4]] or "-"))
    for a, q in slots[:4]:
        svm = 0x100000000 + a
        xs = code_xrefs(svm)
        if xs:
            print("      slot vm %#x xrefs: %s" % (svm, xs[:5]))
