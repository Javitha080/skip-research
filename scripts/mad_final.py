"""#40/#42 final: dump createActivationInfo IMP (type handling, #42),
isEntitled IMP (gate mechanism, #40), deny path 0x100330fbc (#40)."""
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


def decode_ptr(v):
    t = IMAGE_BASE + (v & 0xFFFFFFFF)
    if 0x100001780 <= t < 0x100410000:
        return t
    t36 = v & 0xFFFFFFFFF
    if 0x100001780 <= t36 < 0x100410000:
        return t36
    return None


def read_cstr(vm, maxlen=160):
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


def qword(vm):
    fo = vm2file(vm)
    if fo is None:
        return None
    return struct.unpack_from("<Q", d, fo)[0]


def cfstring_value(struct_vm):
    b = qword(struct_vm + 16)
    if b is None:
        return None
    tgt = decode_ptr(b)
    return read_cstr(tgt) if tgt else None


def dump(start_vm, end_vm, label, maxins=400):
    f = vm2file(start_vm)
    fe = vm2file(end_vm)
    print("\n=== %#x..%#x (%s) ===" % (start_vm, end_vm, label))
    insns = list(md.disasm(d[f:fe], start_vm))
    adrp_at = {}
    count = 0
    for k, ins in enumerate(insns):
        if ins.mnemonic == "adrp":
            ops = ins.op_str.split(", ")
            try:
                adrp_at[k] = (ops[0], int(ops[1].lstrip("#"), 0))
            except (ValueError, IndexError):
                pass
        line = "%#011x  %-7s %s" % (ins.address, ins.mnemonic, ins.op_str)
        if ins.mnemonic in ("add", "ldr") and k - 1 in adrp_at:
            rd, tgt = adrp_at[k - 1]
            ops = ins.op_str.split(", ")
            addr = None
            if ins.mnemonic == "add" and len(ops) == 3 and ops[0] == ops[1] and ops[2].startswith("#"):
                addr = tgt + int(ops[2][1:], 0)
            elif ins.mnemonic == "ldr" and len(ops) >= 2 and ops[1].startswith("["):
                parts = [p2.strip() for p2 in ops[1][1:].split(",")]
                if len(parts) == 2 and parts[0] == rd and parts[1].startswith("#"):
                    addr = tgt + int(parts[1][1:], 0)
            if addr is not None:
                s = read_cstr(addr, 100)
                if s and len(s) > 3:
                    line += "   ; %#x %r" % (addr, s[:70])
                else:
                    v2 = qword(addr)
                    if v2 is not None:
                        t2 = decode_ptr(v2)
                        if t2:
                            sv = cfstring_value(t2) or read_cstr(t2, 70)
                            if sv:
                                line += "   ; %#x -> %r" % (addr, sv[:70])
        print(line)
        count += 1
        if ins.mnemonic in ("ret", "retaa", "retab") or count >= maxins:
            break


# 1. isEntitled IMP - gate mechanism
dump(0x100329058, 0x1003291C0, "isEntitled: IMP", maxins=120)

# 2. createActivationInfo IMP - type handling (#42)
dump(0x10032C7D0, 0x10032CA80, "createActivationInfoWithCompletionBlock: IMP", maxins=260)

# 3. deny path after CopyAttestation gate tbz
dump(0x100330FBC, 0x100331060, "CopyAttestation deny path", maxins=90)
