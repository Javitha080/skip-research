"""lockdownd: resolve how service-name / error strings are referenced.

- ADR (pc-relative, +-1MB) xrefs to raw string vms
- CFString structs in __DATA whose buffer low32 == string file offset
- ADRP+ADD xrefs to those CFString structs
- locate handle_start_service function body
"""
import struct

import capstone
import numpy as np

BIN = r"analysis\rootfs_extract\usr\libexec\lockdownd"
TEXT_SIZE = 0xBC000
DATA_C = (0xBC000, 0xD4000)  # file range of __DATA_CONST
DATA = (0xD4000, 0xD8000)
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
d = open(BIN, "rb").read()

STRINGS = {
    0xA0698: "not_within_session",
    0xA06EC: "com.apple.afc",
    0xA06FA: "com.apple.afc.unrestricted",
    0xA0715: "com.apple.mobile.installation_proxy",
    0xA0739: "com.apple.mobile.file_relay",
    0xA0755: "com.apple.mobile.FactoryServices",
    0xA05E1: "insecure_notification_proxy",
    0xA060E: "com.apple.preboardservice_v2",
    0xA062B: "Device not unlocked since boot",
    0xA0675: "attempting to spawn",
    0xA0559: "Failed to start service",
    0xA04EA: "handle_start_service",
}

# ---- 1. CFString structs: 3rd Q low32 == file offset ---------------------
print("== CFString structs (buffer low32 == string file offset) ==")
cfstr = {}
for off, lab in STRINGS.items():
    pat = struct.pack("<Q", off)  # low 32 bits of vm == file off (base 4GB aligned)
    hits = []
    st = 0
    while True:
        i = d.find(pat, st)
        if i < 0:
            break
        st = i + 1
        if i % 8:
            continue
        q = struct.unpack_from("<Q", d, i)[0]
        # CFString: buf is3rd Q; struct starts 16 bytes before
        if i >= 16:
            isa, flags = struct.unpack_from("<QQ", d, i - 16)
            # tagged/isa plausible: isa high bits small, flags has length in top byte
            if 0 < (flags >> 56) < 0x80 and (isa >> 40) in (0x1000, 0x100000, 0xC000, 0x1):
                hits.append((i - 16, q))
    print("  %-36s file_off=%#x -> %s" % (lab, off, [hex(h[0]) for h in hits[:4]]))
    cfstr[off] = [h[0] for h in hits]

# ---- 2. ADR xrefs to raw strings ----------------------------------------
code = d[:TEXT_SIZE]
n = TEXT_SIZE // 4
arr = np.frombuffer(code[: n * 4], dtype="<u4")
rel = np.arange(n, dtype=np.int64) * 4
pc = 0x100000000 + rel
is_adr = (arr & np.uint32(0x9F000000)) == np.uint32(0x10000000)
immlo = ((arr >> 29) & 3).astype(np.int64)
immhi = ((arr >> 5) & 0x7FFFF).astype(np.int64)
imm = (immhi << 2) | immlo
imm = np.where(imm >= (1 << 20), imm - (1 << 21), imm)
adr_tgt = pc + imm

print()
print("== ADR xrefs to raw strings ==")
for off, lab in STRINGS.items():
    tgt = 0x100000000 + off
    hits = np.where(is_adr & (adr_tgt == np.int64(tgt)))[0]
    print("  %-36s %s" % (lab, [hex(0x100000000 + int(rel[i])) for i in hits[:6]]))

# ---- 3. ADRP+ADD xrefs to CFString structs ------------------------------
is_adrp = (arr & np.uint32(0x9F000000)) == np.uint32(0x90000000)
a_lo = ((arr >> 29) & 3).astype(np.int64)
a_hi = ((arr >> 5) & 0x7FFFF).astype(np.int64)
a_imm = (a_hi << 2) | a_lo
a_imm = np.where(a_imm >= (1 << 20), a_imm - (1 << 21), a_imm)
adrp_tgt = (pc & ~np.int64(0xFFF)) + (a_imm << 12)
is_add = (arr & np.uint32(0xFFC00000)) == np.uint32(0x91000000)
add_imm = (arr >> 10) & np.uint32(0xFFF)

print()
print("== ADRP+ADD xrefs to CFString structs ==")
for off, lab in STRINGS.items():
    out = []
    for cs in cfstr.get(off, [])[:3]:
        cvm = 0x100000000 + cs
        page = cvm & ~0xFFF
        o = cvm - page
        for i in np.where(is_adrp & (adrp_tgt == np.int64(page)))[0]:
            i = int(i)
            for j in range(1, 6):
                if i + j < n and is_add[i + j] and int(add_imm[i + j]) == o:
                    if ((int(arr[i + j])) & 0x1F) == ((int(arr[i])) & 0x1F):
                        out.append(0x100000000 + int(rel[i]))
                        break
    print("  %-36s %s" % (lab, [hex(x) for x in out[:6]]))

# ---- 4. handle_start_service function body ------------------------------
print()
print("== handler region: disasm around xrefs 0x1000205e8 ==")
f = 0x205E8 - 0x100
for ins in md.disasm(d[f : f + 0x140], 0x100000000 + f):
    print("  %#011x  %-6s %s" % (ins.address, ins.mnemonic, ins.op_str))
