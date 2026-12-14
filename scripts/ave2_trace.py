"""Def-use trace: what do AppleAVE2 callees A (0x84d6774) and B (0x83c5140)
do with the received &NTL-field pointer, and what base do their indexed
loads actually use?

KC mapping: vm = file + 0x7004000  (file = vm - 0x7004000).
"""
import capstone

KC = r"analysis\kernelcache_release.bin"
MAP = 0xFFFFFFF007004000  # KC __TEXT vmaddr at fileoff 0
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
d = open(KC, "rb").read()


def v2f(vm):
    return vm - MAP


def trace(fn_vm, load_vm, arg_reg, label):
    f0 = v2f(fn_vm)
    # function end: next pacibsp after start+8
    end = None
    for a in range(f0 + 8, f0 + 0x3000, 4):
        if int.from_bytes(d[a : a + 4], "little") == 0xD503237F:
            end = a
            break
    if end is None:
        end = f0 + 0x3000
    fl = v2f(load_vm)
    print()
    print("== %s: fn vm %#x..%#x (file %#x..%#x), load at vm %#x ==" % (
        label, fn_vm, fn_vm + (end - f0), f0, end, load_vm))
    writes = []
    READ_ONLY = ("str", "stp", "cmp", "tst", "cmn", "b", "bl", "blr", "ret",
                 "cbz", "cbnz", "tbz", "tbnz", "ccmp", "csinc")
    for ins in md.disasm(d[f0:fl], fn_vm):
        ops = ins.op_str
        # writes to arg_reg: first operand == arg_reg (or W variant)
        dst = ops.split(",")[0].strip()
        if dst in ("x%d" % arg_reg, "w%d" % arg_reg):
            if ins.address == load_vm:
                continue
            if ins.mnemonic.startswith(READ_ONLY):
                continue
            writes.append((ins.address, ins.mnemonic, ops))
    print("  writes to x%d before load site:" % arg_reg)
    for a, m, o in writes:
        print("    %#014x  %-6s %s" % (a, m, o))
    if not writes:
        print("    (none - register holds entry value / arg)")
    # also print the load site context
    print("  load site:")
    for ins in md.disasm(d[v2f(load_vm) - 0x10 : v2f(load_vm) + 0x20], load_vm - 0x10):
        mark = " <== " if ins.address == load_vm else "     "
        print("   %s%#014x  %-6s %s" % (mark, ins.address, ins.mnemonic, ins.op_str))


# callee A: entry 0x84d6774, x2 -> x21, indexed load at 0x84d6968
trace(0xFFFFFFF0084D6774, 0xFFFFFFF0084D6968, 21, "callee A")

# callee B: entry 0x83c5140, x5 -> x23, indexed load at 0x83c5504
trace(0xFFFFFFF0083C5140, 0xFFFFFFF0083C5504, 23, "callee B")

# and callee B's other indexed load at 0x83c5464 uses x24 (=x19+8) - show it
print()
print("== callee B: x24 origin (x19+8?) ==")
for ins in md.disasm(d[v2f(0xFFFFFFF0083C5440) : v2f(0xFFFFFFF0083C5470)], 0xFFFFFFF0083C5440):
    print("   %#014x  %-6s %s" % (ins.address, ins.mnemonic, ins.op_str))
