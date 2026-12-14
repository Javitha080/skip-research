"""#40/#42 attempt2:
1. fixed decode_ptr (auth = low32 + image base, no bit63 requirement)
2. data-ptr search -> CFString structs -> xrefs -> gate fns (.spi/isEntitled)
3. raw dump around msgSend site 0x1002e5b94
4. relative method list parse -> IMPs of the3 selectors -> dump with gates
"""
import struct

import capstone

BIN = r"analysis\rootfs_extract\usr\libexec\mobileactivationd"
d = open(BIN, "rb").read()
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

IMAGE_BASE = 0x100000000
TEXT_LO, TEXT_HI = 0x100001780, 0x1003D0000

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


def decode_ptr(v):
    t = IMAGE_BASE + (v & 0xFFFFFFFF)
    if TEXT_LO <= t < TEXT_HI:
        return t, "auth"
    t36 = v & 0xFFFFFFFFF
    if TEXT_LO <= t36 < TEXT_HI:
        return t36, "rebase"
    return None, None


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


# --- xref helpers ---
TEXT = [s for s in segs if s[0] == "__TEXT"][0]
tv, ts, tf, tfsize = TEXT[1], TEXT[2], TEXT[3], TEXT[4]
NTEXT = min(ts, tfsize) // 4


def xrefs(target_vm, window=8):
    page = target_vm & ~0xFFF
    o = target_vm - page
    out = []
    for i in range(NTEXT):
        w = struct.unpack_from("<I", d, tf + i * 4)[0]
        pc = tv + i * 4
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
                if i + j >= NTEXT:
                    break
                w2 = struct.unpack_from("<I", d, tf + (i + j) * 4)[0]
                if (w2 & 0xFFC00000) == 0x91000000 and (w2 & 0x1F) == rd and ((w2 >> 5) & 0x1F) == rd and ((w2 >> 10) & 0xFFF) == o:
                    out.append(pc)
                    break
        elif (w & 0x9F000000) == 0x10000000:
            immlo = (w >> 29) & 3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm >= (1 << 20):
                imm -= (1 << 21)
            if pc + imm == target_vm:
                out.append(pc)
    return out


def find_fn_start(addr, limit=0x4000):
    f = vm2file(addr)
    p = f
    while p >= 0 and f - p < limit:
        w = struct.unpack_from("<I", d, p)[0]
        if w == 0xD503237F or (w & 0xFFC003FF) == 0xA9807BFD:
            return file2vm(p)
        p -= 4
    return None


def dump_range(start_vm, end_vm, label):
    f = vm2file(start_vm)
    fe = vm2file(end_vm)
    print("\n=== raw %#x..%#x (%s) ===" % (start_vm, end_vm, label))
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
                        vm2, _ = decode_ptr(buf)
                        if vm2:
                            s2 = read_cstr(vm2)
                            if s2:
                                line += "   ; %#x CFStr(%r)" % (addr, s2[:60])
        print(line)


# 1. fixed data-ptr search
TARGETS = {
    0x1003BD1E4: ".spi entitlement cstring",
    0x1003C6009: "isEntitled selector",
    0x1003C4FDE: "copyAttestation selector",
    0x1003C61EF: "issueUCRT selector",
}
for tvm, lab in TARGETS.items():
    hits = []
    for sname, vm, vs, fo, fs in segs:
        if not sname.startswith("__DATA"):
            continue
        for p in range(fo, fo + fs - 8, 8):
            v = struct.unpack_from("<Q", d, p)[0]
            dec, kind = decode_ptr(v)
            if dec == tvm:
                hits.append((vm + (p - fo), kind, v))
    print("\n### %s vm %#x data-ptr hits: %s" % (lab, tvm, [(hex(a), k) for a, k, _ in hits]))
    seen = set()
    for loc, kind, v in hits:
        for xvm in (loc - 16, loc):
            for xr in xrefs(xvm):
                f = find_fn_start(xr)
                if f and f not in seen:
                    seen.add(f)
                    dump_range(f, f + 0x400, "%s via %#x" % (lab, xvm))

# 2. raw around msgSend site
dump_range(0x1002E5AE0, 0x1002E5C40, "around createActivationInfo msgSend@0x1002e5b94")

# 3. relative method lists -> IMPs
MEthLIST_FO, MEthLIST_SZ = 0x352760, 0x113C
WANT = {
    0x1003C4FDE: "copyAttestation",
    0x1003C5372: "createActivationInfo",
    0x1003C61EF: "issueUCRT",
}
print("\n=== relative method list scan ===")
base = MEthLIST_FO
# walk lists: header int32 entsizeAndFlags, int32 count, entries of entsize bytes
pos = 0
found_imps = []
while pos + 8 <= MEthLIST_SZ:
    entsize_flags, count = struct.unpack_from("<ii", d, base + pos)
    entsize = entsize_flags & 0xFFFF
    rel_flag = bool(entsize_flags & 0x80000000)
    if not (0 < entsize <= 32 and 0 < count < 4096):
        pos += 4  # resync
        continue
    hdr_vm = file2vm(base + pos)
    entries_off = base + pos + 8
    ok = True
    for i in range(count):
        eoff = entries_off + i * entsize
        if eoff + entsize > base + MEthLIST_SZ:
            ok = False
            break
        if rel_flag and entsize >= 12:
            name_off, types_off, imp_off = struct.unpack_from("<iii", d, eoff)
            name_vm = file2vm(eoff) + name_off
            imp_vm = file2vm(eoff + 8) + imp_off
            if name_vm in WANT:
                found_imps.append((WANT[name_vm], imp_vm, hdr_vm))
    if ok:
        pos = entries_off + count * entsize
    else:
        pos += 4

for lab, imp, hdr in found_imps:
    print("  IMP %s @ %#x (list %#x)" % (lab, imp, hdr))
