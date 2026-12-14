"""#40/#42 attempt3: generic materialization xrefs (adrp+add / adrp+ldr / ADR),
pointer-table hop for .spi CFString, stub->selector map + bl sites,
methlist hexdump + parse, fn containing the createActivationInfo dispatch."""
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


TEXT = [s for s in segs if s[0] == "__TEXT"][0]
tv, ts, tf, tfsize = TEXT[1], TEXT[2], TEXT[3], TEXT[4]
NTEXT = min(ts, tfsize) // 4


def xrefs(target_vm, window=10, with_ldr=True, with_add=True, with_adr=True):
    """Code sites materializing target_vm: adrp+add, adrp+ldr, ADR."""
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
                if (w2 & 0x1F) != rd:
                    continue
                # adrp+add -> addr
                if with_add and (w2 & 0xFFC00000) == 0x91000000 and ((w2 >> 5) & 0x1F) == rd and ((w2 >> 10) & 0xFFF) == o:
                    out.append((pc, "add"))
                    break
                # adrp+ldr -> load from addr (selref/CFString-ptr tables)
                if with_ldr and (w2 & 0xFFC00000) == 0xF9400000 and ((w2 >> 5) & 0x1F) == rd:
                    imm12 = (w2 >> 10) & 0xFFF
                    if (w2 >> 22) & 1:  # scaled
                        imm12 <<= 3
                    if imm12 == o:
                        out.append((pc, "ldr"))
                        break
                # ldraa/ldrab (auth load) 0xF8400000-ish? ldraa encoding: 11111000 010 imm12 010 Rn Rt -> 0xF8400400?
                if with_ldr and (w2 & 0xFFC00C00) == 0xF8400400 and ((w2 >> 5) & 0x1F) == rd:
                    imm12 = (w2 >> 10) & 0xFFF
                    if (w2 >> 22) & 1:
                        imm12 <<= 3
                    if imm12 == o:
                        out.append((pc, "ldraa"))
                        break
        elif with_adr and (w & 0x9F000000) == 0x10000000:
            immlo = (w >> 29) & 3
            immhi = (w >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm >= (1 << 20):
                imm -= (1 << 21)
            if pc + imm == target_vm:
                out.append((pc, "adr"))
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
        if ins.mnemonic in ("add", "ldr", "ldraa", "ldrab") and k - 1 in adrp_at:
            rd, tgt = adrp_at[k - 1]
            ops = ins.op_str.split(", ")
            addr = None
            if ins.mnemonic == "add" and len(ops) == 3 and ops[0] == ops[1] and ops[2].startswith("#"):
                addr = tgt + int(ops[2][1:], 0)
            elif ins.mnemonic in ("ldr", "ldraa", "ldrab") and len(ops) >= 2 and ops[1].startswith("["):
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
                        # or it IS an encoded ptr (table entry) -> decode directly
                        vm3, _ = decode_ptr(struct.unpack_from("<Q", d, fo)[0])
                        if vm3 and read_cstr(vm3):
                            line += "   ; %#x -> %r" % (addr, read_cstr(vm3)[:60])
        print(line)


SPI_CFSTR = 0x1003F3688
SELREFS = {
    0x1003FDF88: "isEntitled",
    0x1003FE6F0: "copyAttestation",
    0x1003FE720: "issueUCRT",
    0x1003FDC18: "createActivationInfo",
}

# A. xrefs to CFString struct + selrefs
print("########## xrefs: .spi CFString struct")
for xr, kind in xrefs(SPI_CFSTR):
    f = find_fn_start(xr)
    print("  %#x (%s) fn=%s" % (xr, kind, hex(f) if f else "?"))
    if f:
        dump_range(f, f + 0x300, ".spi CFString via %#x" % xr)

print("\n########## xrefs: selrefs")
for sr, lab in SELREFS.items():
    hits = xrefs(sr)
    print("  %s selref %#x: %s" % (lab, sr, [(hex(a), k) for a, k in hits]))

# B. pointer-table hop: who points to the .spi CFString struct?
print("\n########## table hop to .spi CFString")
for sname, vm, vs, fo, fs in segs:
    if not sname.startswith("__DATA"):
        continue
    for p in range(fo, fo + fs - 8, 8):
        v = struct.unpack_from("<Q", d, p)[0]
        dec, _ = decode_ptr(v)
        if dec == SPI_CFSTR:
            loc = vm + (p - fo)
            print("  ptr to CFString struct at %#x" % loc)
            for xr, kind in xrefs(loc):
                f = find_fn_start(xr)
                print("    xref %#x (%s) fn=%s" % (xr, kind, hex(f) if f else "?"))
                if f:
                    dump_range(f, f + 0x300, ".spi via table %#x" % loc)

# C. stub map: full, identify 0x100350ea0 + any stub loading our selrefs
print("\n########## stub map")
STUBS_VM, STUBS_FO, STUBS_SZ = 0x10034F500, 0x34F500, 0x3260
insns = list(md.disasm(d[STUBS_FO:STUBS_FO + STUBS_SZ], STUBS_VM))
stub_map = {}
for i, ins in enumerate(insns):
    if ins.mnemonic != "adrp":
        continue
    try:
        page = int(ins.op_str.split(", ")[1].lstrip("#"), 0)
        rd = ins.op_str.split(",")[0].strip()
    except IndexError:
        continue
    for j in range(1, 4):
        if i + j >= len(insns):
            break
        nxt = insns[i + j]
        if nxt.mnemonic in ("ldr", "ldur", "ldraa", "ldrab") and nxt.op_str.startswith(rd + ", ["):
            off_s = nxt.op_str.split("#")[-1].rstrip("]")
            try:
                stub_map[ins.address] = page + int(off_s, 0)
            except ValueError:
                pass
            break
selref_to_stub = {}
for stub, sr in stub_map.items():
    selref_to_stub.setdefault(sr, []).append(stub)
print("stubs:", len(stub_map))
print("0x100350ea0 ->", hex(stub_map.get(0x100350EA0, 0)))
# decode selref values for our targets
for sr, lab in SELREFS.items():
    stubs = selref_to_stub.get(sr, [])
    print("  %s: stubs %s" % (lab, [hex(s) for s in stubs]))

# D. methlist hexdump
print("\n########## __objc_methlist head")
MF, MS = 0x352760, 0x113C
for i in range(0, 64, 16):
    print("  +%#x: %s" % (i, " ".join("%08x" % struct.unpack_from("<I", d, MF + i + k)[0] for k in range(0, 16, 4))))

# E. fn containing createActivationInfo dispatch (floor = previous retab 0x1002e58d4)
fn = find_fn_start(0x1002E5B94, floor=0x1002E58D8, limit=0x300)
print("\nfn containing dispatch: %s" % (hex(fn) if fn else None))
if fn:
    dump_range(fn, 0x1002E5C90, "dispatch fn head")
