"""lockdownd: locate handle_start_service and the pre-session service allowlist.

lockdownd __TEXT: vm = file + 0x100000000.
"""
import struct

import capstone
import numpy as np

BIN = r"analysis\rootfs_extract\usr\libexec\lockdownd"
TEXT_FILE = 0
TEXT_VM = 0x100000000
TEXT_SIZE = 0xBC000

md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
d = open(BIN, "rb").read()
code = d[TEXT_FILE : TEXT_FILE + TEXT_SIZE]
n = len(code) // 4
arr = np.frombuffer(code[: n * 4], dtype="<u4")
rel = np.arange(n, dtype=np.int64) * 4
vm = TEXT_VM + rel

is_adrp = (arr & np.uint32(0x9F000000)) == np.uint32(0x90000000)
immlo = ((arr >> 29) & 3).astype(np.int64)
immhi = ((arr >> 5) & 0x7FFFF).astype(np.int64)
imm = (immhi << 2) | immlo
imm = np.where(imm >= (1 << 20), imm - (1 << 21), imm)
adrp_tgt = (vm & ~np.int64(0xFFF)) + (imm << 12)
is_add = (arr & np.uint32(0xFFC00000)) == np.uint32(0x91000000)
add_imm = (arr >> 10) & np.uint32(0xFFF)


def xrefs(target, window=6):
    page = target & ~0xFFF
    off = target - page
    out = []
    for i in np.where(is_adrp & (adrp_tgt == np.int64(page)))[0]:
        i = int(i)
        for j in range(1, window):
            if i + j < n and is_add[i + j] and int(add_imm[i + j]) == off:
                if ((int(arr[i + j]) >> 0) & 0x1F) == ((int(arr[i]) >> 0) & 0x1F):
                    out.append(int(rel[i]))
                    break
    return out


targets = {
    0x1000A04EA: "handle_start_service",
    0x1000A0575: "handle_start_service_with_socket",
    0x1000A05E1: "com.apple.mobile.insecure_notification_proxy",
    0x1000A060E: "com.apple.preboardservice_v2",
    0x1000A0698: "not within a session. We cannot start services",
    0x1000A06EC: "com.apple.afc",
    0x1000A0715: "com.apple.mobile.installation_proxy",
    0x1000A062B: "Device not unlocked since boot.",
    0x1000A0675: "attempting to spawn %@ service",
    0x1000A0559: "Failed to start service: %@",
    0x1000A064B: "Device not unlocked within required time.",
}
for t, lab in targets.items():
    xs = xrefs(t)
    print("%-46s xrefs: %s" % (lab, [hex(TEXT_VM + x) for x in xs]))
