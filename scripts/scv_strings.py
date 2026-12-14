"""Decode SCV CFStrings, disasm SCV caller fn, verbatim session-check block,
callers of start-service wrapper."""
import struct

import capstone

BIN = r"analysis\rootfs_extract\usr\libexec\lockdownd"
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
d = open(BIN, "rb").read()


def cstr(f):
    e = d.find(b"\x00", f)
    return d[f:e]


def decode_cfstr(vm):
    f = vm - 0x100000000
    if not (0 <= f < len(d) - 24):
        return None
    buf = struct.unpack_from("<Q", d, f + 16)[0]
    bo = buf & 0xFFFFFFFF
    if 0 < bo < 0xBC000:
        s = cstr(bo)
        if s and all(32 <= c < 127 or c in (9, 10) for c in s[:100]):
            return s.decode()
    s = cstr(f)
    if s and len(s) > 2 and all(32 <= c < 127 for c in s[:100]):
        return s.decode()
    return None


print("== SCV CFStrings ==")
for off, lab in (
    (0xCF5A0, "table[0] store key"),
    (0xCF5C0, "table[1] ==enabled"),
    (0xCF5E0, "table[2] ==disabled"),
    (0xCBD20, "'we got a value for SCV'"),
):
    print("  %#x %-22s = %r" % (0x100000000 + off, lab, decode_cfstr(0x100000000 + off)))
# buffers for table strings (struct+16)
for off in (0xCF5A0, 0xCF5C0, 0xCF5E0):
    buf = struct.unpack_from("<Q", d, off + 16)[0] & 0xFFFFFFFF
    print("  %#x buffer@%#x = %r" % (0x100000000 + off, buf, cstr(buf)))


def dump(start, end, label):
    print("=== %#x..%#x %s ===" % (0x100000000 + start, 0x100000000 + end, label))
    insns = list(md.disasm(d[start:end], 0x100000000 + start))
    adrp_at = {}
    for k, ins in enumerate(insns):
        if ins.mnemonic == "adrp":
            ops = ins.op_str.split(", ")
            try:
                adrp_at[k] = (ops[0], int(ops[1].lstrip("#"), 0))
            except (ValueError, IndexError):
                pass
    for k, ins in enumerate(insns):
        line = "%#011x  %-6s %s" % (ins.address, ins.mnemonic, ins.op_str)
        if ins.mnemonic in ("add", "ldr", "str") and k - 1 in adrp_at:
            rd, tgt = adrp_at[k - 1]
            ops = ins.op_str.split(", ")
            if ins.mnemonic == "add" and len(ops) == 3 and ops[0] == ops[1] and ops[2].startswith("#"):
                addr = tgt + int(ops[2][1:], 0)
            elif ins.mnemonic in ("ldr", "str") and len(ops) >= 2 and ops[1].startswith("["):
                parts = [p.strip() for p in ops[1][1:].split(",")]
                if len(parts) == 2 and parts[0] == rd and parts[1].startswith("#"):
                    addr = tgt + int(parts[1][1:], 0)
                else:
                    addr = None
            else:
                addr = None
            if addr is not None and 0x1000A0000 <= addr < 0x1000E0000:
                s = decode_cfstr(addr)
                if s:
                    line += "   ; %#x = CFStr(%r)" % (addr, s)
                else:
                    try:
                        raw = cstr(addr - 0x100000000)
                        if raw and all(32 <= c < 127 for c in raw[:60]):
                            line += "   ; %#x = %r" % (addr, raw[:60])
                    except Exception:
                        pass
        print(line)
    print()


# SCV caller fn (host fn @0x100028954; helper@0x28840 belongs to it)
dump(0x28900, 0x28AC0, "SCV caller fn (query/get handler?)")
# verbatim session-check block
dump(0x20750, 0x207A0, "session-check block VERBATIM")
# callers of wrapper @0x1000205c0 -> use bl pattern
import numpy as np

TEXT_SIZE = 0xBC000
code = d[:TEXT_SIZE]
n = TEXT_SIZE // 4
arr = np.frombuffer(code[: n * 4], dtype="<u4")
rel = np.arange(n, dtype=np.int64) * 4
pc = 0x100000000 + rel
is_bl = (arr & np.uint32(0xFC000000)) == np.uint32(0x94000000)
bl_imm = arr.astype(np.int64) & np.uint32(0x03FFFFFF)
bl_imm = np.where(bl_imm >= (1 << 25), bl_imm - (1 << 26), bl_imm)
bl_tgt = pc + (bl_imm << 2)
callers = [0x100000000 + int(rel[i]) for i in np.where(is_bl & (bl_tgt == np.int64(0x1000205C0)))[0]]
print("callers of start-service wrapper @0x1000205c0:", [hex(c) for c in callers])
