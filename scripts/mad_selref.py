"""ObjC selector xref for iOS mobileactivationd: find msgSend sites of
copyAttestationDictionaryWithCompletionBlock / createActivationInfo / issueUCRT
and dump the enclosing function to check isEntitled gates."""
import struct
import sys

import capstone

BIN = r"analysis\rootfs_extract\usr\libexec\mobileactivationd"
d = open(BIN, "rb").read()
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

# --- Mach-O header ---
magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, res = struct.unpack_from("<IiiIIIII", d, 0)
print("magic %#x ncmds %d" % (magic, ncmds))
segs = []
off = 32
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", d, off)
    if cmd in (0x19, 0x1):  # LC_SEGMENT_64 / LC_SEGMENT
        if cmd == 0x19:
            segname = d[off + 8:off + 24].split(b"\x00")[0].decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", d, off + 24)
            segs.append((segname, vmaddr, vmsize, fileoff, filesize))
            print("  SEG %-16s vm=%#x+%#x file=%#x+%#x" % (segname, vmaddr, vmsize, fileoff, filesize))
    off += cmdsize


def file2vm(f):
    for name, vm, vs, fo, fs in segs:
        if fo <= f < fo + fs:
            return vm + (f - fo)
    return None


def vm2file(v):
    for name, vm, vs, fo, fs in segs:
        if vm <= v < vm + vs:
            if v - vm < fs:
                return fo + (v - vm)
            return None
    return None


TARGETS = [
    b"copyAttestationDictionaryWithCompletionBlock",
    b"createActivationInfo",
    b"issueUCRT",
]

TEXT_VMS = None
for name, vm, vs, fo, fs in segs:
    if name == "__TEXT":
        TEXT_VMS = (vm, vs, fo, fs)


def str_xrefs(target_vm, window=8):
    """adrp+add sites producing target_vm."""
    page = target_vm & ~0xFFF
    o = target_vm - page
    out = []
    tv, ts, tf, tfsize = TEXT_VMS
    n = min(ts, tfsize) // 4
    base = tf
    for i in range(n):
        w = struct.unpack_from("<I", d, base + i * 4)[0]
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
            w2 = struct.unpack_from("<I", d, base + (i + j) * 4)[0]
            if (w2 & 0xFFC00000) == 0x91000000 and (w2 & 0x1F) == rd and ((w2 >> 5) & 0x1F) == rd and ((w2 >> 10) & 0xFFF) == o:
                out.append(pc)
                break
    return out


def find_fn_start(addr):
    """scan back for pacibsp (0xD503237F) or stp x29,x30 prologue."""
    f = vm2file(addr)
    best = None
    p = f
    while p >= 0 and f - p < 0x4000:
        w = struct.unpack_from("<I", d, p)[0]
        if w == 0xD503237F:  # pacibsp
            best = p
            break
        # stp x29, x30, [sp, #-N]!
        if (w & 0xFFC003FF) == 0xA9807BFD:
            best = p
            break
        p -= 4
    if best is None:
        return None
    return file2vm(best)


def dump_fn(start_vm, label, maxlen=0x300):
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
    for k, ins in enumerate(insns):
        if ins.mnemonic == "ret" or ins.mnemonic == "retaa" or ins.mnemonic == "retab":
            line = "%#011x  %-6s %s" % (ins.address, ins.mnemonic, ins.op_str)
            print(line)
            break
        line = "%#011x  %-6s %s" % (ins.address, ins.mnemonic, ins.op_str)
        # annotate adrp+add targets as strings
        if ins.mnemonic in ("add",) and k - 1 in adrp_at:
            rd, tgt = adrp_at[k - 1]
            ops = ins.op_str.split(", ")
            if len(ops) == 3 and ops[0] == ops[1] and ops[2].startswith("#"):
                addr = tgt + int(ops[2][1:], 0)
                fo = vm2file(addr)
                if fo is not None and 0 <= fo < len(d):
                    e = d.find(b"\x00", fo)
                    s = d[fo:e]
                    if s and all(32 <= c < 127 for c in s[:80]):
                        line += "   ; %r" % s[:70]
        if "x0" in ins.op_str and ins.mnemonic == "mov" and k >= 1:
            pass
        print(line)


for tgt in TARGETS:
    i = d.find(tgt)
    if i < 0:
        print("\n##### selector %r NOT FOUND" % tgt)
        continue
    sv = file2vm(i)
    print("\n##### selector %r at file %#x vm %#x (next byte %r)" % (tgt, i, sv, d[i + len(tgt):i + len(tgt) + 1]))
    # selref: 8-byte ptr to sv
    hits = []
    for name, vm, vs, fo, fs in segs:
        if not name.startswith("__DATA"):
            continue
        for p in range(fo, fo + fs - 8, 8):
            if struct.unpack_from("<Q", d, p)[0] == sv:
                hits.append(vm + (p - fo))
    print("  selrefs:", [hex(h) for h in hits])
    for sr in hits:
        xs = str_xrefs(sr)
        print("  msgSend sites:", [hex(x) for x in xs])
        for x in xs:
            fs_ = find_fn_start(x)
            if fs_:
                dump_fn(fs_, "enclosing of msgSend@%#x" % x, maxlen=0x280)
