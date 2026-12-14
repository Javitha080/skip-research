"""Disassemble lockdownd SCV/fine-grained entitlements enforcement.

Covers:
- enforcement fn prologue @0x10001e3f8 (enforce_fine_grained_entitlements)
- helper @0x100028840 (CFString compare helper)
- pointer table @0x1000bdb20 -> CFString structs @0xcf5a0..0xcf600
"""
import struct

import capstone

BIN = r"analysis\rootfs_extract\usr\libexec\lockdownd"
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
d = open(BIN, "rb").read()


def cstr(f):
    e = d.find(b"\x00", f)
    return d[f:e]


def dec(vm):
    f = vm - 0x100000000
    if not (0 <= f < len(d) - 24):
        return None
    # CFString struct? buffer at +16
    try:
        buf = struct.unpack_from("<Q", d, f + 16)[0]
    except struct.error:
        return None
    bo = buf & 0xFFFFFFFF
    if 0 < bo < 0xBC000:
        s = cstr(bo)
        if s and all(32 <= c < 127 or c in (9, 10) for c in s[:90]):
            return "CFStr(%r)" % s[:80]
    s = cstr(f)
    if s and len(s) > 2 and all(32 <= c < 127 for c in s[:90]):
        return "str(%r)" % s[:80]
    try:
        q = struct.unpack_from("<Q", d, f)[0]
        if q:
            return "slot(%#x)" % q
    except struct.error:
        pass
    return None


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
            # adrp+add -> addr ; adrp+ldr/str [x, #off]
            if ins.mnemonic == "add" and len(ops) == 3 and ops[0] == ops[1] and ops[2].startswith("#"):
                addr = tgt + int(ops[2][1:], 0)
            elif ins.mnemonic in ("ldr", "str") and len(ops) >= 2 and ops[1].startswith("["):
                inner = ops[1][1:]
                parts = [p.strip() for p in inner.split(",")]
                if len(parts) == 2 and parts[0] == rd and parts[1].startswith("#"):
                    addr = tgt + int(parts[1][1:], 0)
                else:
                    addr = None
            else:
                addr = None
            if addr is not None and 0x1000A0000 <= addr < 0x1000D8000:
                de = dec(addr)
                if de:
                    line += "   ; %#x = %s" % (addr, de)
        print(line)
    print()


# 1. enforcement fn
dump(0x1E3F8, 0x1E560, "enforce_fine_grained_entitlements")
# 2. helper @0x28840
dump(0x28840, 0x28900, "helper (CFString compare)")
# 3. pointer table @0xbdb20 (24 Qs) -> targets
print("=== pointer table @0x1000bdb20 ===")
for i in range(0, 40):
    f = 0xBDB20 + i * 8
    q = struct.unpack_from("<Q", d, f)[0]
    tgt = q & 0xFFFFFFFF
    if not (0x100000000 <= q < 0x1000E0000):
        print("  [%d] %#x -> %#x (not vm)" % (i, f, q))
        continue
    de = dec(q)
    print("  [%d] %#x -> %#x %s" % (i, 0x100000000 + f, q, de or ""))
