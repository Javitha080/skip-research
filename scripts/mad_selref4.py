"""Code xrefs (adrp+add) to exact selector/entitlement cstrings in
mobileactivationd + section map; dump enclosing functions."""
import struct

import capstone

BIN = r"analysis\rootfs_extract\usr\libexec\mobileactivationd"
d = open(BIN, "rb").read()
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

segs = []
sections = []
off = 32
_, _, _, _, ncmds, _, _, _ = struct.unpack_from("<IiiIIIII", d, 0)
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", d, off)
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


def file2vm(f):
    for name, vm, vs, fo, fs in segs:
        if fo <= f < fo + fs:
            return vm + (f - fo)
    return None


def vm2file(v):
    for name, vm, vs, fo, fs in segs:
        if vm <= v < vm + vs and (v - vm) < fs:
            return fo + (v - vm)
    return None


def sect_of(vm):
    for sn, sg, sa, ss, so in sections:
        if sa <= vm < sa + ss:
            return "%s.%s" % (sg, sn)
    return "?"


# section map for our strings
for fo, lab in ((0x3C4FDE, "copyAttestation clean"), (0x3C5372, "createActInfo clean"),
                (0x3C61EF, "issueUCRT clean"), (0x3C1125, "copyAttestation log"),
                (0x3BD1E4, ".spi entitlement"), (0x3C6009, "isEntitled str")):
    vm = file2vm(fo)
    print("%-24s file %#x vm %#x sect %s" % (lab, fo, vm, sect_of(vm)))

TEXT = [s for s in segs if s[0] == "__TEXT"][0]
tv, ts, tf, tfsize = TEXT[1], TEXT[2], TEXT[3], TEXT[4]


def str_xrefs(target_vm, window=8):
    """Both ADRP+add and ADR (code+strings share __TEXT here)."""
    page = target_vm & ~0xFFF
    o = target_vm - page
    out = []
    n = min(ts, tfsize) // 4
    for i in range(n):
        w = struct.unpack_from("<I", d, tf + i * 4)[0]
        pc = tv + i * 4
        # ADRP: op=1, bits28-24=10000
        if (w & 0x9F000000) == 0x90000000:
            immlo = (w >> 29) & 3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm >= (1 << 20):
                imm -= (1 << 21)
            if (pc & ~0xFFF) + (imm << 12) != page:
                continue
            rd = w & 0x1F
            for j in range(1, window):
                if i + j >= n:
                    break
                w2 = struct.unpack_from("<I", d, tf + (i + j) * 4)[0]
                if (w2 & 0xFFC00000) == 0x91000000 and (w2 & 0x1F) == rd and ((w2 >> 5) & 0x1F) == rd and ((w2 >> 10) & 0xFFF) == o:
                    out.append(pc)
                    break
        # ADR: op=0, bits28-24=10000
        elif (w & 0x9F000000) == 0x10000000:
            immlo = (w >> 29) & 3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm >= (1 << 20):
                imm -= (1 << 21)
            if pc + imm == target_vm:
                out.append(pc)
    return out


def find_fn_start(addr):
    f = vm2file(addr)
    p = f
    while p >= 0 and f - p < 0x6000:
        w = struct.unpack_from("<I", d, p)[0]
        if w == 0xD503237F or (w & 0xFFC003FF) == 0xA9807BFD:
            return file2vm(p)
        p -= 4
    return None


def dump_fn(start_vm, label, maxlen=0x500, maxins=170):
    f = vm2file(start_vm)
    print("\n=== fn %#x (%s) ===" % (start_vm, label))
    insns = list(md.disasm(d[f:f + maxlen], start_vm))
    adrp_at = {}
    for k, ins in enumerate(insns):
        if ins.mnemonic == "adrp":
            ops = ins.op_str.split(", ")
            try:
                adrp_at[k] = (ops[0], int(ops[1].lstrip("#"), 0))
            except (ValueError, IndexError):
                pass
    count = 0
    for k, ins in enumerate(insns):
        line = "%#011x  %-6s %s" % (ins.address, ins.mnemonic, ins.op_str)
        if ins.mnemonic == "add" and k - 1 in adrp_at:
            rd, tgt = adrp_at[k - 1]
            ops = ins.op_str.split(", ")
            if len(ops) == 3 and ops[0] == ops[1] and ops[2].startswith("#"):
                addr = tgt + int(ops[2][1:], 0)
                fo = vm2file(addr)
                if fo is not None:
                    e = d.find(b"\x00", fo)
                    s = d[fo:e]
                    if s and all(32 <= c < 127 for c in s[:80]) and len(s) > 3:
                        line += "   ; %r" % s[:70]
        print(line)
        count += 1
        if ins.mnemonic in ("ret", "retaa", "retab") or count >= maxins:
            break


TARGETS = [
    (0x3C4FDE, "copyAttestation clean"),
    (0x3C5372, "createActInfo clean"),
    (0x3C61EF, "issueUCRT clean"),
    (0x3C1125, "copyAttestation log"),
    (0x3BD1E4, ".spi entitlement"),
]
for fo, lab in TARGETS:
    vm = file2vm(fo)
    xs = str_xrefs(vm)
    print("\n##### %s vm %#x xrefs: %s" % (lab, vm, [hex(x) for x in xs]))
    seen = set()
    for x in xs:
        fn = find_fn_start(x)
        if fn and fn not in seen:
            seen.add(fn)
            dump_fn(fn, "%s xref@%#x" % (lab, x))
