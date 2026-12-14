"""#40/#42 attempt6: for each isEntitled call site, extract the entitlement
CFString (adrp+add+ldr x2 -> global -> CFString -> buffer), and find who
references the .spi global 0x1003d12c8. Also dump the createActivationInfo
dispatch function fully to check type handling for #42."""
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


def decode_ptr(v):
    t = IMAGE_BASE + (v & 0xFFFFFFFF)
    if 0x100001780 <= t < 0x100410000:
        return t
    t36 = v & 0xFFFFFFFFF
    if 0x100001780 <= t36 < 0x100410000:
        return t36
    return None


def read_cstr(vm, maxlen=140):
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
    """CFString struct: buffer ptr encoded at +16 -> cstring."""
    b = qword(struct_vm + 16)
    if b is None:
        return None
    tgt = decode_ptr(b)
    return read_cstr(tgt) if tgt else None


def resolve_entitlement(global_vm):
    """global holds encoded ptr to CFString struct."""
    v = qword(global_vm)
    if v is None:
        return None
    tgt = decode_ptr(v)
    if tgt is None:
        return None
    # tgt might be the CFString struct (in 0x1003e0000+ cfstring range)
    s = cfstring_value(tgt)
    if s:
        return s
    # or a direct cstring
    return read_cstr(tgt)


SITES = [0x10032A6BC, 0x10032D5F0, 0x10032DAE4, 0x10032FDC8, 0x1003307B8, 0x1003308AC,
         0x100330DEC, 0x100330EE0, 0x100331DA8, 0x1003322E4, 0x100334A08, 0x100335118,
         0x1003357F0, 0x100335D04, 0x100336B98, 0x1003373CC, 0x1003378A8, 0x100337D14]
OPS = ["PerformMigrationXPC", "CopyUCRTXPC", "CopyPCRTXPC", "IssueClientCertificateLegacyXPC",
       "IssueClientCertificateXPC", "(inner issueClientCert)", "CopyAttestationDictionaryXPC",
       "(inner copyAttestation)", "CollectionPerformedXPC", "UpdateBasebandTicketXPC",
       "CopyDCRTStateXPC", "IssueDCRTXPC", "(issueUCRT)", "IssueCollectionXPC",
       "CopyLegacyIdentityXPC", "DeleteLegacyIdentityXPC", "CopyUCRTVersionInfoXPC",
       "CopySalvageStateXPC"]


def find_entitlement_at(site):
    """Walk back 0x60 bytes from site, find adrp+add+ldr x2 pattern -> global."""
    f = vm2file(site)
    lo = max(0, f - 0x80)
    insns = list(md.disasm(d[lo:f + 8], site - (f - lo)))
    adrp_at = {}
    result = None
    for k, ins in enumerate(insns):
        if ins.mnemonic == "adrp":
            ops = ins.op_str.split(", ")
            try:
                adrp_at[k] = (ops[0], int(ops[1].lstrip("#"), 0))
            except (ValueError, IndexError):
                pass
        if ins.mnemonic == "add" and k - 1 in adrp_at:
            rd, tgt = adrp_at[k - 1]
            ops = ins.op_str.split(", ")
            if len(ops) == 3 and ops[0] == ops[1] and ops[2].startswith("#"):
                addr = tgt + int(ops[2][1:], 0)
                # next ldr x2, [xN] where xN == rd
                for j in range(k + 1, min(k + 4, len(insns))):
                    nxt = insns[j]
                    if nxt.mnemonic == "ldr" and nxt.op_str.startswith("x2, [" + rd + "]"):
                        result = addr
                        break
                if result:
                    break
    return result


print("=== entitlement per isEntitled site ===")
for site, op in zip(SITES, OPS):
    g = find_entitlement_at(site)
    ent = resolve_entitlement(g) if g else None
    print("  %#x %-34s global=%s -> %r" % (site, op, hex(g) if g else "?", ent))

# .spi global usage: who loads 0x1003d12c8?
print("\n=== xrefs to .spi global 0x1003d12c8 ===")
TEXT = [s for s in segs if s[0] == "__TEXT"][0]
tv, ts, tf, tfsize = TEXT[1], TEXT[2], TEXT[3], TEXT[4]
NTEXT = min(ts, tfsize) // 4
page = 0x1003D1000
o = 0x2C8
for i in range(NTEXT):
    w = struct.unpack_from("<I", d, tf + i * 4)[0]
    pc = tv + i * 4
    if (w & 0x9F000000) != 0x90000000:
        continue
    immlo = (w >> 29) & 3
    immhi = (w >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm >= (1 << 20):
        imm -= (1 << 21)
    if (pc & ~0xFFF) + (imm << 12) != page:
        continue
    rd = w & 0x1F
    for j in range(1, 8):
        if i + j >= NTEXT:
            break
        w2 = struct.unpack_from("<I", d, tf + (i + j) * 4)[0]
        if (w2 & 0xFFC00000) == 0xF9400000 and ((w2 >> 5) & 0x1F) == rd:
            imm12 = ((w2 >> 10) & 0xFFF) << 3
            if imm12 == o:
                rt = w2 & 0x1F
                print("  adrp+ldr @ %#x -> x%d" % (pc, rt))
                # dump surrounding 0x100 insns
                f2 = vm2file(pc)
                ins2 = list(md.disasm(d[max(0, f2 - 0x100):f2 + 0x180], pc - min(f2, 0x100)))
                adrp_at = {}
                for k, ins in enumerate(ins2):
                    if ins.mnemonic == "adrp":
                        ops = ins.op_str.split(", ")
                        try:
                            adrp_at[k] = (ops[0], int(ops[1].lstrip("#"), 0))
                        except (ValueError, IndexError):
                            pass
                    if ins.mnemonic in ("add", "ldr") and k - 1 in adrp_at:
                        r2, tg2 = adrp_at[k - 1]
                        ops = ins.op_str.split(", ")
                        addr = None
                        if ins.mnemonic == "add" and len(ops) == 3 and ops[0] == ops[1] and ops[2].startswith("#"):
                            addr = tg2 + int(ops[2][1:], 0)
                        elif ins.mnemonic == "ldr" and len(ops) >= 2 and ops[1].startswith("["):
                            parts = [p.strip() for p in ops[1][1:].split(",")]
                            if len(parts) == 2 and parts[0] == r2 and parts[1].startswith("#"):
                                addr = tg2 + int(parts[1][1:], 0)
                        if addr is not None:
                            s = read_cstr(addr, 100)
                            if s and len(s) > 4:
                                ins.address and None
                                print("      %#x %s %s ; %#x %r" % (ins.address, ins.mnemonic, ins.op_str, addr, s[:70]))
                            else:
                                v2 = qword(addr)
                                if v2 is not None:
                                    t2 = decode_ptr(v2)
                                    if t2:
                                        sv = cfstring_value(t2)
                                        if sv:
                                            print("      %#x %s %s ; %#x CFStr(%r)" % (ins.address, ins.mnemonic, ins.op_str, addr, sv[:70]))
                break

# createActivationInfo dispatch fn dump (for #42)
print("\n=== createActivationInfo dispatch fn ===")
fn = 0x1002E58D8  # start guess; find real start by scanning back for pacibsp
f = vm2file(0x1002E5B94)
p = f
while p > 0:
    w = struct.unpack_from("<I", d, p)[0]
    if w == 0xD503237F or (w & 0xFFC003FF) == 0xA9807BFD:
        fn = file2vm(p)
        break
    p -= 4
print("fn start: %#x" % fn)
f0 = vm2file(fn)
insns = list(md.disasm(d[f0:f0 + 0x900], fn))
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
            parts = [p2.strip() for p2 in ops[1][1:].split(",")]
            if len(parts) == 2 and parts[0] == rd and parts[1].startswith("#"):
                addr = tgt + int(parts[1][1:], 0)
        if addr is not None:
            s = read_cstr(addr, 100)
            if s and len(s) > 3:
                line += "   ; %#x %r" % (addr, s[:64])
            else:
                v2 = qword(addr)
                if v2 is not None:
                    t2 = decode_ptr(v2)
                    if t2:
                        sv = cfstring_value(t2) or read_cstr(t2, 60)
                        if sv:
                            line += "   ; %#x -> %r" % (addr, sv[:64])
    print(line)
    count += 1
    if ins.mnemonic in ("ret", "retaa", "retab") or count >= 260:
        break
