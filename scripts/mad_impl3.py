"""#40/#42 attempt4:
1. decode selref 0x1003fdfa8 (the selector next to isEntitled)
2. bl sites of isEntitled stub 0x100350e20 (+ neighbors) -> dump gate fns
3. methlist name-offset scan for the3 selectors -> IMPs -> dump
4. raw dump start of the dispatch function (0x1002e58d8..)
"""
import struct

import capstone

BIN = r"analysis\rootfs_extract\usr\libexec\mobileactivationd"
d = open(BIN, "rb").read()
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

IMAGE_BASE = 0x100000000

segs = []
off = 32
_, _, _, _, ncmds, _, _, _ = struct.unpack_from("<IiiIIIII", d, 0)
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", d, off)
    if cmd == 0x19:
        segname = d[off + 8:off + 24].split(b"\x00")[0].decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", d, off + 24)
        segs.append((segname, vmaddr, vmsize, fileoff, filesize))
    off += cmdsize


def vm2file(v):
    for name, vm, vs, fo, fs in segs:
        if vm <= v < vm + vs and (v - vm) < fs:
            return fo + (v - vm)
    return None


def file2vm(f):
    for name, vm, vs, fo, fs in segs:
        if fo <= f < fo + fs:
            return vm + (f - fo)
    return None


def read_cstr(vm, maxlen=90):
    fo = vm2file(vm)
    if fo is None:
        return None
    e = d.find(b"\x00", fo, fo + maxlen + 1)
    if e < 0:
        return None
    s = d[fo:e]
    if s and all(32 <= c < 127 for c in s):
        return s.decode()
    return None


# 1. decode selrefs around 0x1003fdf88..0x1003fdfb8
print("=== selref neighborhood ===")
for vm in range(0x1003FDF80, 0x1003FDFC0, 8):
    fo = vm2file(vm)
    v = struct.unpack_from("<Q", d, fo)[0]
    tgt = IMAGE_BASE + (v & 0xFFFFFFFF)
    print("  %#x raw %#x -> %#x %r" % (vm, v, tgt, read_cstr(tgt)))

# also 0x100350ea0 stub's selref already = 0x1003fdfa8

# 2. bl sites for stubs
TEXT = [s for s in segs if s[0] == "__TEXT"][0]
tv, ts, tf, tfsize = TEXT[1], TEXT[2], TEXT[3], TEXT[4]
NTEXT = min(ts, tfsize) // 4

STUBS = {
    0x100350E20: "isEntitled",
    0x100350EA0: "selref0x1003fdfa8",
    0x100350E00: "isEntitled(pre-stub?)",
}


def bl_callers(target):
    out = []
    for i in range(NTEXT):
        w = struct.unpack_from("<I", d, tf + i * 4)[0]
        if (w & 0xFC000000) != 0x94000000:
            continue
        pc = tv + i * 4
        imm = w & 0x03FFFFFF
        if imm >= (1 << 25):
            imm -= (1 << 26)
        if pc + (imm << 2) == target:
            out.append(pc)
    return out


def find_fn_start(addr, floor=None, limit=0x4000):
    f = vm2file(addr)
    p = f
    start = f - limit if floor is None else max(vm2file(floor), f - limit)
    while p >= start:
        w = struct.unpack_from("<I", d, p)[0]
        if w == 0xD503237F or (w & 0xFFC003FF) == 0xA9807BFD:
            return file2vm(p)
        p -= 4
    return None


def dump_range(start_vm, end_vm, label):
    f = vm2file(start_vm)
    fe = vm2file(end_vm)
    print("\n=== %#x..%#x (%s) ===" % (start_vm, end_vm, label))
    insns = list(md.disasm(d[f:fe], start_vm))
    adrp_at = {}
    for k, ins in enumerate(insns):
        if ins.mnemonic == "adrp":
            ops = ins.op_str.split(", ")
            try:
                adrp_at[k] = (ops[0], int(ops[1].lstrip("#"), 0))
            except (ValueError, IndexError):
                pass
    for k, ins in enumerate(insns):
        line = "%#011x  %-7s %s" % (ins.address, ins.mnemonic, ins.op_str)
        if ins.mnemonic in ("add", "ldr") and k - 1 in adrp_at:
            rd, tgt = adrp_at[k - 1]
            ops = ins.op_str.split(", ")
            addr = None
            if ins.mnemonic == "add" and len(ops) == 3 and ops[0] == ops[1] and ops[2].startswith("#"):
                addr = tgt + int(ops[2][1:], 0)
            elif ins.mnemonic == "ldr" and len(ops) >= 2 and ops[1].startswith("["):
                parts = [p.strip() for p in ops[1][1:].split(",")]
                if len(parts) == 2 and parts[0] == rd and parts[1].startswith("#"):
                    addr = tgt + int(parts[1][1:], 0)
            if addr is not None:
                s = read_cstr(addr)
                if s and len(s) > 2:
                    line += "   ; %#x %r" % (addr, s[:64])
                else:
                    fo = vm2file(addr)
                    if fo is not None and fo + 24 < len(d):
                        buf = struct.unpack_from("<Q", d, fo + 16)[0]
                        tgt2 = IMAGE_BASE + (buf & 0xFFFFFFFF)
                        s2 = read_cstr(tgt2)
                        if s2:
                            line += "   ; %#x CFStr(%r)" % (addr, s2[:60])
        print(line)


print("\n=== bl sites ===")
for stub, lab in STUBS.items():
    cs = bl_callers(stub)
    print("  %s stub %#x: %s" % (lab, stub, [hex(c) for c in cs]))
    for c in cs:
        f = find_fn_start(c)
        print("    caller %#x fn %s" % (c, hex(f) if f else "?"))
        if f:
            dump_range(f, min(f + 0x500, c + 0x100), "%s gate" % lab)

# 3. methlist name-offset scan
print("\n=== methlist scan for selector name offsets ===")
MF, MS = 0x352760, 0x113C
WANT = {
    0x1003C4FDE: "copyAttestation",
    0x1003C5372: "createActivationInfo",
    0x1003C61EF: "issueUCRT",
    0x1003C6009: "isEntitled",
}
for p in range(0, MS - 4, 4):
    val = struct.unpack_from("<i", d, MF + p)[0]
    field_vm = file2vm(MF + p)
    name_vm = field_vm + val
    if name_vm in WANT:
        print("  name-field @ %#x val %d -> %s" % (field_vm, val, WANT[name_vm]))
        # entry: name at p; types at p+4; imp at p+8
        if p + 12 <= MS:
            imp_off = struct.unpack_from("<i", d, MF + p + 8)[0]
            imp_vm = file2vm(MF + p + 8) + imp_off
            print("      types: %r  IMP %#x" % (read_cstr(file2vm(MF + p + 4) + struct.unpack_from("<i", d, MF + p + 4)[0]) or "?", imp_vm))
            dump_range(imp_vm, imp_vm + 0x280, "%s IMP" % WANT[name_vm])

# 4. raw dump dispatch fn start
dump_range(0x1002E58D8, 0x1002E5A40, "dispatch fn start (post-0x1002e58d8)")
