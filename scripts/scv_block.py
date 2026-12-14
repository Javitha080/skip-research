"""Dump: SCV helper/host fn prologue, session-check block after0x2082c,
and the start-service wrapper caller @0x10002746c context."""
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
                else:
                    try:
                        e = d.find(b"\x00", addr - 0x100000000)
                        raw = d[addr - 0x100000000:e]
                        if raw and all(32 <= c < 127 for c in raw[:60]):
                            line += "   ; %#x = %r" % (addr, raw[:60])
                    except Exception:
                        pass
        print(line)
    print()


dump(0x28840, 0x28910, "SCV helper/host fn start")
dump(0x2082C, 0x20A60, "session/pair block after w8 calc")
dump(0x273E0, 0x274C0, "wrapper caller context @0x10002746c")
