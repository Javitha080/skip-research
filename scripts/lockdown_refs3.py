"""lockdownd: find code xrefs to CFString slots via adrp+LDR (global load)."""
import struct

import capstone
import numpy as np

BIN = r"analysis\rootfs_extract\usr\libexec\lockdownd"
TEXT_SIZE = 0xBC000
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
d = open(BIN, "rb").read()

SLOTS = {
    0xCB4B0: "Failed_to_start_service",
    0xCB510: "did_not_specify_service",
    0xCB530: "insecure_notification_proxy",
    0xCB550: "preboardservice_v2",
    0xCB570: "not_unlocked_since_boot",
    0xCB590: "not_unlocked_within_time",
    0xCB5B0: "attempting_to_spawn",
    0xCB5D0: "not_within_session",
    0xCB610: "com.apple.afc",
    0xCB630: "com.apple.afc.unrestricted",
    0xCB650: "installation_proxy",
    0xCB670: "file_relay",
    0xCB690: "FactoryServices",
}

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
# LDR X, [Xn, #imm] (unsigned, scaled8): 0xF9400000 family
is_ldrx = (arr & np.uint32(0xFFC00000)) == np.uint32(0xF9400000)
ldrx_imm = (arr >> 10) & np.uint32(0xFFF)


def xrefs(slot_vm, window=5):
    page = slot_vm & ~0xFFF
    o = slot_vm - page
    out = []
    for i in np.where(is_adrp & (adrp_tgt == np.int64(page)))[0]:
        i = int(i)
        rd_a = int(arr[i]) & 0x1F
        for j in range(1, window):
            if i + j >= n:
                break
            w = int(arr[i + j])
            # ldr x?, [x_rd, #imm]
            if (w & 0xFFC00000) == 0xF9400000 and ((w >> 5) & 0x1F) == rd_a:
                if int(ldrx_imm[i + j]) * 8 == o:
                    out.append(("adrp+ldrx", 0x100000000 + int(rel[i]),
                                0x100000000 + int(rel[i + j])))
                    break
            # add x?, x_rd, #imm
            if (w & 0xFFC00000) == 0x91000000 and ((w >> 5) & 0x1F) == rd_a:
                if int(add_imm[i + j]) == o and (w & 0x1F) == rd_a:
                    out.append(("adrp+add", 0x100000000 + int(rel[i]),
                                0x100000000 + int(rel[i + j])))
                    break
    return out


for slot, lab in sorted(SLOTS.items()):
    xs = xrefs(0x100000000 + slot)
    print("%-28s slot=%#x -> %s" % (lab, slot, xs if xs else "-"))
