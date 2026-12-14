"""Resolve lockdownd lazy-stub addresses to imported symbol names."""
import struct

import capstone

BIN = r"analysis\rootfs_extract\usr\libexec\lockdownd"
d = open(BIN, "rb").read()
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

# fixups header
base = None
dc = None
ncmds = struct.unpack_from("<I", d, 16)[0]
off = 32
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", d, off)
    if cmd == 0x80000034:
        base = struct.unpack_from("<I", d, off + 8)[0]
    if cmd == 0x19:
        name = d[off + 8 : off + 24].split(b"\x00")[0].decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", d, off + 24)
        if name == "__DATA_CONST":
            dc = (vmaddr, fileoff)
    off += cmdsize

ver, starts, imp_off, sym_off, imp_cnt, imp_fmt, flagsz = struct.unpack_from("<IIIIIII", d, base)
pool = base + sym_off
imports = []
for i in range(imp_cnt):
    w = struct.unpack_from("<I", d, base + imp_off + i * 4)[0]
    no = w >> 9
    s = pool + no
    imports.append(d[s : d.find(b"\x00", s)].decode("latin1"))


def slot_name(vm):
    fo = dc[1] + (vm - dc[0])
    w = struct.unpack_from("<Q", d, fo)[0]
    if (w >> 63) & 1:
        ordi = w & 0xFFFFFF
        return imports[ordi] if ordi < len(imports) else "?"
    return "rebase:%#x" % w


def resolve_stub(stub_vm):
    f = stub_vm - 0x100000000
    insns = list(md.disasm(d[f : f + 0x10], stub_vm))
    # adrp x17, page ; add x17, x17, #off ; ldr x16, [x17] ; braa
    page = None
    add_off = None
    for ins in insns:
        if ins.mnemonic == "adrp":
            page = int(ins.op_str.split(", ")[1].lstrip("#"), 0)
        elif ins.mnemonic == "add" and page is not None:
            add_off = int(ins.op_str.split(", ")[2].lstrip("#"), 0)
        elif ins.mnemonic == "ldr" and page is not None:
            return slot_name(page + add_off)
    return "?"


STUBS = {
    0x100002D10: "conn-state getter",
    0x100002CFC: "conn-state getter 2",
    0x10000E764: "store lookup (x0,x1,x2)",
    0x10000CBF8: "unlocked-within-time",
    0x1000108D4: "length/valid?",
    0x10001085C: "get dict value?",
    0x10001094C: "f(value) gate helper",
    0x100010910: "nonnull check?",
    0x100010B18: "host-ip helper",
    0x10001AD48: "map lookup(map,key)",
    0x10001B668: "log fn",
    0x100001EC0: "log2 fn",
    0x100001E64: "dict create?",
    0x100093E98: "CFDict fn (UseHostTracker)",
    0x1000946A8: "unlocked-since-boot?",
    0x100027C78: "alloc dict",
    0x10000FFC0: "escrow unlock",
    0x100094128: "err release",
    0x100094118: "release",
}
for a, lab in sorted(STUBS.items()):
    print("%#x  %-28s %s" % (a, lab, resolve_stub(a)))
