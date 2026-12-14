"""#40/#42 attempt5:
1. decode globals holding entitlement CFStrings (0x1003d12c8 etc.)
2. ObjC class walk (classlist -> ro -> method lists) for the3 selectors
3. inventory: XPC op tag + entitlement for each isEntitled call site
4. methlist mystery: types string + name decode at 0x1003FE520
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


def decode_ptr(v):
    t = IMAGE_BASE + (v & 0xFFFFFFFF)
    if 0x100001780 <= t < 0x100410000:
        return t
    t36 = v & 0xFFFFFFFFF
    if 0x100001780 <= t36 < 0x100410000:
        return t36
    return None


def read_cstr(vm, maxlen=120):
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


def resolve(vm, depth=0):
    """Follow encoded ptr; if CFString struct, get its buffer string."""
    if depth > 3:
        return None
    v = qword(vm)
    if v is None:
        return None
    tgt = decode_ptr(v)
    if tgt:
        s = read_cstr(tgt)
        if s:
            return s
        # maybe CFString struct at tgt: buffer at +16
        b = qword(tgt + 16)
        if b:
            t2 = decode_ptr(b)
            if t2:
                s2 = read_cstr(t2)
                if s2:
                    return s2
        return resolve(tgt, depth + 1)
    return None


# 1. globals
print("=== entitlement globals ===")
for vm in (0x1003D12C8, 0x1003D1120, 0x1003D17A0, 0x1003D1348, 0x1003D1668, 0x1003D1558, 0x1003D1570, 0x1003D1648, 0x1003D1278):
    v = qword(vm)
    tgt = decode_ptr(v) if v is not None else None
    s = resolve(vm) if tgt else None
    print("  %#x raw %s -> %s %r" % (vm, hex(v) if v is not None else "?", hex(tgt) if tgt else "?", s))

# CFString struct direct: .spi at 0x1003f3688 buffer -> .spi string confirmed earlier

# 2. class walk
print("\n=== class walk ===")
CLASSLIST_VM, CLASSLIST_FO, CLASSLIST_SZ = 0x1003F9BC8, 0x3F9BC8, 0x50
WANT = {
    0x1003C4FDE: "copyAttestation",
    0x1003C5372: "createActivationInfo",
    0x1003C61EF: "issueUCRT",
}


def read_method_list(ml_vm, out):
    """relative method list walk."""
    fo = vm2file(ml_vm)
    if fo is None:
        return
    entsize_flags, count = struct.unpack_from("<ii", d, fo)
    entsize = entsize_flags & 0xFFFF
    rel = bool(entsize_flags & 0x80000000)
    if not (0 < entsize <= 32 and 0 < count < 8192):
        return
    for i in range(count):
        eoff = fo + 8 + i * entsize
        if eoff + entsize > len(d):
            return
        if rel and entsize >= 12:
            name_off = struct.unpack_from("<i", d, eoff)[0]
            imp_off = struct.unpack_from("<i", d, eoff + 8)[0]
            name_vm = file2vm(eoff) + name_off
            imp_vm = file2vm(eoff + 8) + imp_off
            s = read_cstr(name_vm, 120)
            if name_vm in WANT or (s and any(s.startswith(w[:20]) for w in ("copyAttestation", "createActivationInfo", "issueUCRT"))):
                out.append((WANT.get(name_vm, s), imp_vm, ml_vm))
        else:
            # absolute? name ptr at eoff (fixup-encoded), imp at eoff+8
            np = decode_ptr(struct.unpack_from("<Q", d, eoff)[0] or 0)
            ip = decode_ptr(struct.unpack_from("<Q", d, eoff + 8)[0] or 0)
            if np:
                s = read_cstr(np, 120)
                if s and any(s.startswith(w[:20]) for w in ("copyAttestation", "createActivationInfo", "issueUCRT")):
                    out.append((s, ip or 0, ml_vm))


found = []
for i in range(CLASSLIST_SZ // 8):
    cls = decode_ptr(qword(CLASSLIST_VM + i * 8) or 0)
    if not cls:
        continue
    # class: isa@0 super@8 cache@16 data@24 (ro ptr, low bits mask)
    data = qword(cls + 24)
    ro = decode_ptr(data or 0)
    if not ro:
        continue
    # class_ro_t: flags u32, instanceStart u32, instanceSize u32, [reserved u32 if 64bit?], then ptrs:
    # layout (arm64, non-fragile): 0:flags 4:instanceStart 8:instanceSize 12:reserved 16:ivarLayout 24:name 32:baseMethods 40:baseProtocols ...
    # BUT with chained ptrs these are8-byte encoded at 16,24,32,...
    clsname_ptr = decode_ptr(qword(ro + 24) or 0)
    clsname = read_cstr(clsname_ptr) if clsname_ptr else "?"
    for moff in (32, 40):  # baseMethods candidates
        ml = decode_ptr(qword(ro + moff) or 0)
        if ml:
            read_method_list(ml, found)
    print("  class %r ro %#x" % (clsname, ro))

for name, imp, ml in found:
    print("  FOUND %s IMP %#x (list %#x)" % (name, imp, ml))

# 3. inventory of isEntitled sites: op tag near each
print("\n=== isEntitled call-site inventory ===")
SITES = [0x10032A6BC, 0x10032D5F0, 0x10032DAE4, 0x10032FDC8, 0x1003307B8, 0x1003308AC,
         0x100330DEC, 0x100330EE0, 0x100331DA8, 0x1003322E4, 0x100334A08, 0x100335118,
         0x1003357F0, 0x100335D04, 0x100336B98, 0x1003373CC, 0x1003378A8, 0x100337D14]
TEXT = [s for s in segs if s[0] == "__TEXT"][0]
tv, ts, tf, tfsize = TEXT[1], TEXT[2], TEXT[3], TEXT[4]


def adrp_add_strings(pc, back=0x180, fwd=0x40):
    """collect adrp+add string annotations around pc."""
    f = vm2file(pc)
    lo = max(0, f - back)
    insns = list(md.disasm(d[lo:f + fwd], pc - (f - lo)))
    adrp_at = {}
    out = []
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
                s = read_cstr(addr, 90)
                if s and len(s) > 3:
                    out.append(s)
    return out


for pc in SITES:
    strs = adrp_add_strings(pc)
    # keep interesting: XPC op tags / log names (filter short junk)
    interesting = [s for s in strs if len(s) > 6 and not s.startswith("%")][:6]
    print("  %#x: %s" % (pc, interesting))

# 4. methlist mystery
print("\n=== methlist mystery ===")
print("types@0x1003C8777:", repr(read_cstr(0x1003C8777)))
v = qword(0x1003FE520)
t = decode_ptr(v or 0)
print("name@0x1003FE520 raw %s -> %s %r" % (hex(v or 0), hex(t) if t else "?", read_cstr(t) if t else None))
imp = file2vm(0x352770) + struct.unpack_from("<i", d, 0x352770)[0]
print("first-entry IMP: %#x" % imp)
