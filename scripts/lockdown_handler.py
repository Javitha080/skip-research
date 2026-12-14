"""Disassemble lockdownd handle_start_service (0x1000206b8..0x100020cac)
with every adrp+add target annotated: CFString struct -> contents,
raw cstring -> contents, data slot -> value.
"""
import struct

import capstone

BIN = r"analysis\rootfs_extract\usr\libexec\lockdownd"
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
d = open(BIN, "rb").read()


def cstr(file_off):
    e = d.find(b"\x00", file_off)
    return d[file_off:e]


def decode(vm):
    """vm -> readable content."""
    f = vm - 0x100000000
    if not (0 <= f < len(d) - 24):
        return None
    # CFString struct? buffer at +16
    buf = struct.unpack_from("<Q", d, f + 16)[0]
    bo = buf & 0xFFFFFFFF
    if 0 < bo < 0xBC000:
        s = cstr(bo)
        if s and all(32 <= c < 127 or c in (9, 10) for c in s[:80]):
            return "CFStr(%r)" % s[:70]
    # plain cstring?
    s = cstr(f)
    if s and len(s) > 2 and all(32 <= c < 127 for c in s[:80]):
        return "str(%r)" % s[:70]
    # data slot?
    q = struct.unpack_from("<Q", d, f)[0]
    return "slot(%#x)" % q


START, END = 0x206B8, 0x20CAC
code = d[START:END]
# first pass: collect adrp pages
insns = list(md.disasm(code, 0x100000000 + START))
adrp_at = {}
for k, ins in enumerate(insns):
    if ins.mnemonic == "adrp":
        # compute target
        ops = ins.op_str.split(", ")
        rd = ops[0]
        tgt = int(ops[1].lstrip("#"), 0)
        adrp_at[k] = (rd, tgt)

for k, ins in enumerate(insns):
    line = "%#011x  %-6s %s" % (ins.address, ins.mnemonic, ins.op_str)
    note = ""
    if ins.mnemonic == "add" and k - 1 in adrp_at:
        rd_a, tgt = adrp_at[k - 1]
        ops = ins.op_str.split(", ")
        if len(ops) == 3 and ops[0] == ops[1] and ops[2].startswith("#"):
            addr = tgt + int(ops[2][1:], 0)
            if 0x1000C0000 <= addr < 0x1000D8000 or 0x1000A0000 <= addr < 0x1000BC000:
                dec = decode(addr)
                if dec:
                    note = "   ; %#x = %s" % (addr, dec)
    print(line + note)
