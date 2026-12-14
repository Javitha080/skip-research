"""Selref/CFString-xref search for the three exact #40/#42 selectors in
mobileactivationd, then dump enclosing functions."""
import struct

import capstone

BIN = r"analysis\rootfs_extract\usr\libexec\mobileactivationd"
d = open(BIN, "rb").read()
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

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


SELV = {
    "copyAttestation": file2vm(0x3C4FDE),
    "createActivationInfo": file2vm(0x3C5372),
    "issueUCRT": file2vm(0x3C61EF),
}
print({k: hex(v) for k, v in SELV.items()})

refs = {}
for name, sv in SELV.items():
    print("\n### %s vm %#x" % (name, sv))
    found = []
    for sname, vm, vs, fo, fs in segs:
        if not sname.startswith("__DATA"):
            continue
        for p in range(fo, fo + fs - 8, 8):
            val = struct.unpack_from("<Q", d, p)[0]
            if (val & 0xFFFFFFFFF) == (sv & 0xFFFFFFFFF) and ((val >> 36) & 0xFF) == 0:
                found.append((vm + (p - fo), val))
    for srf, val in found:
        kind = "bind" if (val >> 63) & 1 else "rebase"
        print("  ptr @ %#x raw %#x (%s)" % (srf, val, kind))
    refs[name] = [f[0] for f in found]

# code xrefs (adrp+add) to those pointer locations
TEXT = [s for s in segs if s[0] == "__TEXT"][0]
tv, ts, tf, tfsize = TEXT[1], TEXT[2], TEXT[3], TEXT[4]


def str_xrefs(target_vm, window=8):
    page = target_vm & ~0xFFF
    o = target_vm - page
    out = []
    n = min(ts, tfsize) // 4
    for i in range(n):
        w = struct.unpack_from("<I", d, tf + i * 4)[0]
        if (w & 0x9F000000) != 0x90000000:
            continue
        pc = tv + i * 4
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


def dump_fn(start_vm, label, maxlen=0x400):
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
        if ins.mnemonic in ("ret", "retaa", "retab") or count > 130:
            break


for name, ptrs in refs.items():
    for p in ptrs:
        xs = str_xrefs(p)
        print("\n%s: xrefs to %#x: %s" % (name, p, [hex(x) for x in xs]))
        for x in xs:
            fn = find_fn_start(x)
            if fn:
                dump_fn(fn, "enclosing msgSend@%#x" % x)
