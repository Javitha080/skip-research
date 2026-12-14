"""Clean ARM64 disassembler with string xref resolution (no ANSI).

Usage:
  python disasm.py <binary> <start_hex> <end_hex> [--strings]

Resolves adrp/add pairs to __cstring/__cfstring values and marks bl targets
with known import names or string refs, so control flow is readable.
"""
import struct
import sys

import capstone
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG


def load_segments(d):
    ncmds = struct.unpack_from("<I", d, 16)[0]
    off = 32
    segs = []
    for _ in range(ncmds):
        cmd = struct.unpack_from("<I", d, off)[0]
        sz = struct.unpack_from("<I", d, off + 4)[0]
        if cmd == 0x19:  # LC_SEGMENT_64
            name = d[off + 8:off + 24].split(b"\x00")[0].decode()
            vmaddr = struct.unpack_from("<Q", d, off + 24)[0]
            vmsize = struct.unpack_from("<Q", d, off + 32)[0]
            fileoff = struct.unpack_from("<Q", d, off + 40)[0]
            filesize = struct.unpack_from("<Q", d, off + 48)[0]
            segs.append((name, vmaddr, vmsize, fileoff, filesize))
        off += sz
    return segs


def load_imports(d):
    """symbol name by stub vmaddr, via LC_SYMTAB + dyld info (nlist64)."""
    ncmds = struct.unpack_from("<I", d, 16)[0]
    off = 32
    symoff = nsyms = stroff = 0
    dysym = None
    for _ in range(ncmds):
        cmd = struct.unpack_from("<I", d, off)[0]
        sz = struct.unpack_from("<I", d, off + 4)[0]
        if cmd == 0x2:  # LC_SYMTAB
            symoff, nsyms, stroff = struct.unpack_from("<III", d, off + 8)
        elif cmd == 0xb:  # LC_DYSYMTAB
            dysym = struct.unpack_from("<IIIIIIIIIIIIIIIIII", d, off + 8)
        off += sz
    if not symoff:
        return {}
    out = {}
    for i in range(nsyms):
        nlist = symoff + i * 16
        n_strx = struct.unpack_from("<I", d, nlist)[0]
        n_type = d[nlist + 4]
        n_sect = d[nlist + 5]
        n_value = struct.unpack_from("<Q", d, nlist + 8)[0]
        if (n_type & 0xE) == 0xE and n_strx:  # N_SECT -> defined symbol
            end = d.find(b"\x00", stroff + n_strx)
            name = d[stroff + n_strx:end].decode("latin1", "replace")
            out[n_value] = name
    return out


def read_cstr(d, segs, vm):
    for _, vmaddr, vmsize, fileoff, filesize in segs:
        if vmaddr <= vm < vmaddr + filesize:
            o = fileoff + (vm - vmaddr)
            if o >= len(d):
                return None
            end = d.find(b"\x00", o)
            if end < 0 or end - o > 300:
                return None
            try:
                return d[o:end].decode("ascii")
            except UnicodeDecodeError:
                return None
    return None


def main():
    path = sys.argv[1]
    start = int(sys.argv[2], 16)
    end = int(sys.argv[3], 16)
    d = open(path, "rb").read()
    segs = load_segments(d)
    syms = load_imports(d)

    text = next(s for s in segs if s[0] == "__TEXT")
    _, tvm, tvs, tfo, tfs = text
    if not (tvm <= start < tvm + tfs):
        print("start not in __TEXT", file=sys.stderr)
        return

    code = d[tfo + (start - tvm): tfo + (end - tvm)]
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = True

    # Pre-scan for adrp/add pairs to build a register->string map per address
    adrp_targets = {}  # addr -> (reg, page)
    for insn in md.disasm(code, start):
        if insn.mnemonic == "adrp":
            for op in insn.operands:
                if op.type == ARM64_OP_REG:
                    adrp_targets[insn.address] = (op.reg, insn.operands[1].imm)

    reg_state = {}  # reg -> vmaddr (string page base), reset at branches
    last_addr = None
    for insn in md.disasm(code, start):
        if last_addr is not None and insn.address != last_addr + 4:
            reg_state = {}
        last_addr = insn.address
        note = ""

        if insn.mnemonic == "adrp":
            for op in insn.operands:
                if op.type == ARM64_OP_REG:
                    reg_state[op.reg] = insn.operands[1].imm
        elif insn.mnemonic == "add" and len(insn.operands) == 3:
            dst, src, imm = insn.operands
            immv = imm.imm
            if (dst.type == ARM64_OP_REG and src.type == ARM64_OP_REG
                    and imm.type == ARM64_OP_IMM and src.reg in reg_state
                    and 0 < immv < 0x10000):
                vm = reg_state[src.reg] + immv
                s = read_cstr(d, segs, vm)
                if s is not None:
                    reg_state[dst.reg] = None
                    note = '  ; -> "%s"' % s[:90]
                else:
                    # maybe a CFString struct: isa+info+ptr at vm
                    p = vm
                    if p and p in segs or True:
                        # try reading pointer at vm+16 (cfstring data ptr)
                        s2 = read_cfstring(d, segs, vm)
                        if s2:
                            note = '  ; CFSTR "%s"' % s2[:90]
                    reg_state[dst.reg] = None
        elif insn.mnemonic in ("bl", "b"):
            tgt = insn.operands[0].imm if insn.operands else 0
            nm = syms.get(tgt)
            if nm:
                note = "  ; -> %s" % nm
            else:
                s = read_cstr(d, segs, tgt)
                if s:
                    note = '  ; -> "%s"' % s[:80]
        elif insn.mnemonic == "cbz" or insn.mnemonic == "cbnz" or insn.mnemonic in ("b.eq", "b.ne", "b.gt", "b.lt", "b.ge", "b.le", "b.hi", "b.lo", "b.hs", "b.ls", "tbz", "tbnz"):
            pass

        print("0x%x  %-8s %s%s" % (insn.address, insn.mnemonic, insn.op_str, note))


def read_cfstring(d, segs, vm):
    """CFString struct: 0 isa, 8 info, 16 cstr ptr, 24 length."""
    for _, vmaddr, vmsize, fileoff, filesize in segs:
        if vmaddr <= vm + 24 < vmaddr + filesize:
            o = fileoff + (vm - vmaddr)
            if o + 24 > len(d):
                return None
            ptr = struct.unpack_from("<Q", d, o + 16)[0]
            ln = struct.unpack_from("<Q", d, o + 24)[0]
            if 0 < ln < 300:
                s = read_cstr(d, segs, ptr)
                if s and len(s) >= ln:
                    return s[:ln]
            return None
    return None


if __name__ == "__main__":
    main()
