"""Diagnostic: why no xrefs in mobileactivationd.
1. load commands (chained fixups?)
2. all adrp/adr targeting the target pages (context dump)
3. does DATA contain ANY pointer into __objc_methname (sanity for fixup decode)
4. loose DATA scan for the .spi entitlement string vm
"""
import struct

BIN = r"analysis\rootfs_extract\usr\libexec\mobileactivationd"
d = open(BIN, "rb").read()

segs = []
sections = []
cmds = []
off = 32
_, _, _, _, ncmds, _, _, _ = struct.unpack_from("<IiiIIIII", d, 0)
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", d, off)
    cmds.append((hex(cmd), cmdsize))
    if cmd == 0x19:
        segname = d[off + 8:off + 24].split(b"\x00")[0].decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", d, off + 24)
        nsects = struct.unpack_from("<I", d, off + 64)[0]
        segs.append((segname, vmaddr, vmsize, fileoff, filesize))
        so = off + 72
        for _s in range(nsects):
            sectname = d[so:so + 16].split(b"\x00")[0].decode()
            segname2 = d[so + 16:so + 32].split(b"\x00")[0].decode()
            saddr, ssize, soff = struct.unpack_from("<QQI", d, so + 32)
            sections.append((sectname, segname2, saddr, ssize, soff))
            so += 80
    off += cmdsize

print("load cmds:", cmds)
print("\nsections:")
for sn, sg, sa, ss, so in sections:
    print("  %-24s %-14s vm=%#x+%#x file=%#x" % (sn, sg, sa, ss, so))

methname = [s for s in sections if s[0] == "__objc_methname"][0]
mn_lo, mn_hi = methname[2], methname[2] + methname[3]
print("\nmethname range %#x..%#x" % (mn_lo, mn_hi))

# 2. adrp/adr targeting pages of interest
TEXT = [s for s in segs if s[0] == "__TEXT"][0]
tv, ts, tf, tfsize = TEXT[1], TEXT[2], TEXT[3], TEXT[4]
n = min(ts, tfsize) // 4

import capstone

md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

targets = {0x1003BD000: ".spi page", 0x1003C4000: "copyAttest page", 0x1003C5000: "createActInfo page", 0x1003C6000: "issueUCRT/isEntitled page"}
for i in range(n):
    w = struct.unpack_from("<I", d, tf + i * 4)[0]
    pc = tv + i * 4
    hit = None
    if (w & 0x9F000000) == 0x90000000:  # ADRP
        immlo = (w >> 29) & 3
        immhi = (w >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm >= (1 << 20):
            imm -= (1 << 21)
        tgt_page = (pc & ~0xFFF) + (imm << 12)
        if tgt_page in targets:
            hit = tgt_page
    elif (w & 0x9F000000) == 0x10000000:  # ADR
        immlo = (w >> 29) & 3
        immhi = (w >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm >= (1 << 20):
            imm -= (1 << 21)
        tgt = pc + imm
        if (tgt & ~0xFFF) in targets:
            hit = tgt & ~0xFFF
    if hit is not None:
        ctx = list(md.disasm(d[tf + i * 4:tf + i * 4 + 24], pc))
        print("adr@%#x -> %s (%s): %s" % (pc, hex(hit), targets[hit],
              " ; ".join("%s %s" % (c.mnemonic, c.op_str) for c in ctx[:3])))

# 3. count DATA pointers into methname (raw and low36)
raw_cnt = 0
lo36_cnt = 0
samples = []
for sname, vm, vs, fo, fs in segs:
    if not sname.startswith("__DATA"):
        continue
    for p in range(fo, fo + fs - 8, 8):
        val = struct.unpack_from("<Q", d, p)[0]
        if mn_lo <= val < mn_hi:
            raw_cnt += 1
            if len(samples) < 5:
                samples.append(("raw", hex(vm + (p - fo)), hex(val)))
        elif mn_lo <= (val & 0xFFFFFFFFF) < mn_hi:
            lo36_cnt += 1
            if len(samples) < 10:
                samples.append(("lo36", hex(vm + (p - fo)), hex(val)))
print("\nDATA ptrs into methname: raw=%d lo36-only=%d" % (raw_cnt, lo36_cnt))
print("samples:", samples)

# 4. loose scan for .spi string vm 0x1003bd1e4
spi = 0x1003BD1E4
for sname, vm, vs, fo, fs in segs:
    if not sname.startswith("__DATA"):
        continue
    for p in range(fo, fo + fs - 8, 8):
        val = struct.unpack_from("<Q", d, p)[0]
        if (val & 0xFFFFFFFFF) == (spi & 0xFFFFFFFFF) or val == spi:
            print("spi ptr @ %#x raw %#x" % (vm + (p - fo), val))
