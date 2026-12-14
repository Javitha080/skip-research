"""#40/#42 deep dive:
1. dump fn containing createActivationInfo msgSend @0x1002e5b94
2. find stubs for copyAttestation/issueUCRT selrefs (scan stubs by page)
3. find encoded data pointers to .spi cstring / isEntitled selector /
   copyAttestation selector -> CFString structs -> code xrefs -> gate dump
"""
import struct

import capstone

BIN = r"analysis\rootfs_extract\usr\libexec\mobileactivationd"
d = open(BIN, "rb").read()
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

IMAGE_BASE = 0x100000000
METHNAME_LO, METHNAME_HI = 0x1003C3581, 0x1003C7605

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


def find_fn_start(addr, limit=0x8000):
    f = vm2file(addr)
    p = f
    while p >= 0 and f - p < limit:
        w = struct.unpack_from("<I", d, p)[0]
        if w == 0xD503237F or (w & 0xFFC003FF) == 0xA9807BFD or (w & 0xFFC07FFF) == 0xA9BF7BFD:
            return file2vm(p)
        p -= 4
    return None


def decode_ptr(v):
    """Return vm if v looks like an encoded pointer to __TEXT."""
    if v >> 63:
        vm = IMAGE_BASE + (v & 0xFFFFFFFF)
        if 0x100001780 <= vm < 0x1003D0000:
            return vm, "auth"
    t36 = v & 0xFFFFFFFFF
    if 0x100001780 <= t36 < 0x1003D0000:
        return t36, "rebase"
    return None, None


def dump_fn(start_vm, label, maxlen=0x600, maxins=200):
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
                fo = vm2file(addr)
                if fo is not None:
                    e = d.find(b"\x00", fo)
                    s = d[fo:e]
                    if s and len(s) > 2 and all(32 <= c < 127 for c in s[:80]):
                        line += "   ; %#x %r" % (addr, s[:64])
                    else:
                        # maybe CFString struct at addr? decode buffer at +16
                        try:
                            buf = struct.unpack_from("<Q", d, fo + 16)[0]
                            vm2, _ = decode_ptr(buf)
                            if vm2:
                                fo2 = vm2file(vm2)
                                e2 = d.find(b"\x00", fo2)
                                s2 = d[fo2:e2]
                                if s2 and all(32 <= c < 127 for c in s2[:80]):
                                    line += "   ; %#x CFStr(%r)" % (addr, s2[:60])
                        except Exception:
                            pass
        print(line)
        count += 1
        if ins.mnemonic in ("ret", "retaa", "retab") or count >= maxins:
            break


# 1. createActivationInfo msgSend enclosing fn
site = 0x1002E5B94
fn = find_fn_start(site)
print("createActivationInfo msgSend@%#x enclosing fn: %s" % (site, hex(fn) if fn else None))
if fn:
    dump_fn(fn, "createActivationInfo dispatch", maxlen=0x700, maxins=230)

# 2. stubs for other two selrefs: scan __objc_stubs for adrp+ldr to their page
STUBS_VM, STUBS_FO, STUBS_SZ = 0x10034F500, 0x34F500, 0x3260
selrefs = {
    0x1003FE6F0: "copyAttestation",
    0x1003FE720: "issueUCRT",
    0x1003FDC18: "createActivationInfo",
}
insns = list(md.disasm(d[STUBS_FO:STUBS_FO + STUBS_SZ], STUBS_VM))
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
                sr = page + int(off_s, 0)
            except ValueError:
                continue
            if sr in selrefs:
                print("stub %#x -> selref %#x (%s)" % (ins.address, sr, selrefs[sr]))
            break

# 3. encoded data pointers to targets
TARGETS = {
    0x1003BD1E4: ".spi entitlement cstring",
    0x1003C6009: "isEntitled selector",
    0x1003C4FDE: "copyAttestation selector",
    0x1003C61EF: "issueUCRT selector",
    0x1003C5372: "createActivationInfo selector",
}
# --- xref helpers over __text ---
TEXT = [s for s in segs if s[0] == "__TEXT"][0]
tv, ts, tf, tfsize = TEXT[1], TEXT[2], TEXT[3], TEXT[4]
NTEXT = min(ts, tfsize) // 4


def xrefs(target_vm, window=8):
    """adrp+add and ADR sites in __text producing target_vm."""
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
    seen_fns = set()
    for loc, kind, v in hits:
        for xvm in (loc - 16, loc):  # CFString struct and direct
            for xr in xrefs(xvm):
                f = find_fn_start(xr)
                if f and f not in seen_fns:
                    seen_fns.add(f)
                    dump_fn(f, "%s via %#x xref@%#x" % (lab, xvm, xr), maxlen=0x500, maxins=170)
