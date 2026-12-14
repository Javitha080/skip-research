"""Decode mobileactivationd __objc_selrefs (arm64e auth rebase: target:32 =
offset from image base), map stubs -> selrefs, find bl-stub msgSend sites."""
import struct

import capstone

BIN = r"analysis\rootfs_extract\usr\libexec\mobileactivationd"
d = open(BIN, "rb").read()
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

IMAGE_BASE = 0x100000000
SELREFS_FO, SELREFS_SZ = 0x3FD930, 0x10C8
STUBS_VM, STUBS_FO, STUBS_SZ = 0x10034F500, 0x34F500, 0x3260
METHNAME_LO, METHNAME_HI = 0x1003C3581, 0x1003C7605

# raw eyeball
print("first 16 selref raw:")
for i in range(16):
    v = struct.unpack_from("<Q", d, SELREFS_FO + i * 8)[0]
    print("  [%d] %#018x" % (i, v))


def try_decode(v):
    # candidate 1: auth rebase target:32 = offset from image base
    t32 = v & 0xFFFFFFFF
    vm = IMAGE_BASE + t32
    if METHNAME_LO <= vm < METHNAME_HI:
        return vm
    # candidate 2: non-auth rebase target:36 = full vmaddr low36
    t36 = v & 0xFFFFFFFFF
    if METHNAME_LO <= t36 < METHNAME_HI:
        return t36
    # candidate 3: raw
    if METHNAME_LO <= v < METHNAME_HI:
        return v
    return None


def sel_str(vm):
    fo = vm - IMAGE_BASE  # __TEXT fileoff0 for vm0x100000000+
    if not (0 <= fo < len(d)):
        return None
    e = d.find(b"\x00", fo)
    s = d[fo:e]
    if not s or len(s) > 90:
        return None
    if not all(32 <= c < 127 for c in s):
        return None
    return s.decode()


ok = 0
total = SELREFS_SZ // 8
mapping = {}  # selref vm -> selector str
bad = []
for i in range(total):
    fo = SELREFS_FO + i * 8
    v = struct.unpack_from("<Q", d, fo)[0]
    vm = try_decode(v)
    if vm:
        s = sel_str(vm)
        if s:
            ok += 1
            mapping[0x1003FD930 + i * 8] = (s, v)
            continue
    bad.append((0x1003FD930 + i * 8, v))
print("\ndecoded %d/%d selrefs; failures: %d" % (ok, total, len(bad)))
print("fail samples:", [(hex(a), hex(b)) for a, b in bad[:6]])
# sample decoded
items = list(mapping.items())[:10]
for k, (s, v) in items:
    print("  selref %#x raw %#x -> %r" % (k, v, s))

# save full mapping
with open(r"analysis\mad_selrefs.txt", "w", encoding="utf-8") as f:
    for k in sorted(mapping):
        s, v = mapping[k]
        f.write("%#x %#x %s\n" % (k, v, s))
print("wrote analysis/mad_selrefs.txt (%d)" % len(mapping))

# --- stubs: disasm __objc_stubs -> (stub_vm -> selref_vm) ---
print("\n=== stubs ===")
stub_map = {}
insns = list(md.disasm(d[STUBS_FO:STUBS_FO + STUBS_SZ], STUBS_VM))
i = 0
while i < len(insns):
    ins = insns[i]
    if ins.mnemonic == "adrp":
        # expect ldr/ldraa next, then b
        try:
            page = int(ins.op_str.split(", ")[1].lstrip("#"), 0)
            rd = ins.op_str.split(",")[0].strip()
            nxt = insns[i + 1]
            if nxt.mnemonic in ("ldr", "ldur") and nxt.op_str.startswith(rd + ", ["):
                off_s = nxt.op_str.split("#")[-1].rstrip("]")
                selref = page + int(off_s, 0)
                stub_map[ins.address] = selref
        except (IndexError, ValueError):
            pass
    i += 1
print("stubs with selref loads:", len(stub_map))
# reverse: selref -> stub
selref_to_stub = {}
for stub, sr in stub_map.items():
    selref_to_stub.setdefault(sr, []).append(stub)

# --- find bl sites to stubs for our selectors ---
TARGET_SORS = ["copyAttestationDictionaryWithCompletionBlock:options:completion:",
               "createActivationInfoWithCompletionBlock:",
               "issueUCRT:withCompletionBlock:"]
rev = {}
for sr, (s, v) in mapping.items():
    rev.setdefault(s, []).append(sr)

TEXT_FO, TEXT_SZ, TEXT_VM = 0x1780, 0x34CA7C, 0x100001780
n = TEXT_SZ // 4
bl_sites = {}  # stub_vm -> [pc]
for i in range(n):
    w = struct.unpack_from("<I", d, TEXT_FO + i * 4)[0]
    if (w & 0xFC000000) != 0x94000000:
        continue
    pc = TEXT_VM + i * 4
    imm = w & 0x03FFFFFF
    if imm >= (1 << 25):
        imm -= (1 << 26)
    tgt = pc + (imm << 2)
    if tgt in stub_map:
        bl_sites.setdefault(tgt, []).append(pc)

print("total bl->stub sites:", sum(len(v) for v in bl_sites.values()))

for tsel in TARGET_SORS:
    srs = rev.get(tsel, [])
    print("\n### %r selrefs: %s" % (tsel, [hex(x) for x in srs]))
    for sr in srs:
        for stub in selref_to_stub.get(sr, []):
            sites = bl_sites.get(stub, [])
            print("   stub %#x -> msgSend sites: %s" % (stub, [hex(x) for x in sites]))
