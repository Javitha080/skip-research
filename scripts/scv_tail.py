"""Find where the AllowUnactivatedService gate value survives to the deny msg,
and the exact error string at 0x100020abc (pair-record / session paths)."""
import struct

import capstone

BIN = r"analysis\rootfs_extract\usr\libexec\lockdownd"
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
d = open(BIN, "rb").read()


def decode_cfstr(vm):
    f = vm - 0x100000000
    if not (0 <= f < len(d) - 24):
        return None
    buf = struct.unpack_from("<Q", d, f + 16)[0]
    bo = buf & 0xFFFFFFFF
    if 0 < bo < 0xBC000:
        e = d.find(b"\x00", bo)
        s = d[bo:e]
        if s and all(32 <= c < 127 or c in (9, 10) for c in s[:100]):
            return s.decode()
    e = d.find(b"\x00", f)
    s = d[f:e]
    if s and len(s) > 2 and all(32 <= c < 127 for c in s[:100]):
        return s.decode()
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
        print(line)
    print()


# 1. after spawn: AllowUnactivatedService result consumption
dump(0x20140, 0x20380, "brick deny + DeveloperMode + spawn tail")
# 2. session/pair-record deny paths
dump(0x20ABC, 0x20B80, "deny paths @0x20abc (session/pair record)")
# 3. where is 'prohibited from running' + what x0/x3 formatting
dump(0x209F0, 0x20AC0, "pre-0x20abc region")
