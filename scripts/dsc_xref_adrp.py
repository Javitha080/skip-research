"""Find ARM64 adrp/add and adrp/ldr xrefs to target vms inside a DSC sub-cache.

Used to locate code referencing os_log format strings and __objc_selref slots
without relying on pointer values (which are chained-fixup encoded).

Usage: python dsc_xref_adrp.py <cache-name> <vm-hex> [<vm-hex> ...] [--disasm]
"""
import struct
import sys

import capstone
import numpy as np
from dissect.apfs import APFS

DMG = r"D:\ios27\SystemOS_141-08646-234.dmg"


def load(name):
    fh = open(DMG, "rb")
    apfs = APFS(fh)
    node = apfs.volumes[0].root
    for part in ("System", "Library", "Caches", "com.apple.dyld"):
        node = node.get(part).inode
    for de in node.iterdir():
        if de.is_file() and de.name == name:
            st = de.inode.open()
            ch = []
            while True:
                b = st.read(1 << 24)
                if not b:
                    break
                ch.append(b)
            st.close()
            data = b"".join(ch)
            moff, mcnt = struct.unpack_from("<II", data, 0x10)
            maps = []
            for i in range(mcnt):
                addr, size, foff, _a, _b = struct.unpack_from("<QQQII", data, moff + i * 32)
                maps.append((addr, size, foff))
            return data, maps
    raise SystemExit("cache not found: " + name)


def off2vm(maps, off):
    for addr, size, foff in maps:
        if foff <= off < foff + size:
            return addr + (off - foff)
    return None


def main():
    cache = sys.argv[1]
    goals = [int(g, 16) for g in sys.argv[2:] if not g.startswith("--")]
    do_disasm = "--disasm" in sys.argv
    data, maps = load(cache)
    base = maps[0][0] - maps[0][2]  # vm for file offset 0 (usually foff=0)
    print("cache %s  vm_base=%#x  size=%#x  mappings=%s" % (
        cache, base, len(data), ["%#x+%#x@%#x" % m for m in maps]), flush=True)

    nwords = len(data) // 4
    arr = np.frombuffer(data[:nwords * 4], dtype="<u4")
    pc = base + np.arange(nwords, dtype=np.int64) * 4

    # ADRP
    is_adrp = (arr & np.uint32(0x9F000000)) == np.uint32(0x90000000)
    idx = np.nonzero(is_adrp)[0]
    insn = arr[idx]
    immlo = ((insn >> np.uint32(29)) & np.uint32(3)).astype(np.int64)
    immhi = ((insn >> np.uint32(5)) & np.uint32(0x7FFFF)).astype(np.int64)
    imm21 = (immhi << 2) | immlo
    imm21 = np.where(imm21 >= (1 << 20), imm21 - (1 << 21), imm21)
    page = (pc[idx] & ~np.int64(0xFFF)) + (imm21 << 12)
    rd = (insn & np.uint32(31)).astype(np.int64)

    # ADD immediate pairs: adrp rd ; add rd, rd, #imm
    if len(idx) and idx[-1] + 1 < nwords:
        nxt = arr[idx + 1]
    else:
        nxt = np.uint32(0)
    is_add = (nxt & np.uint32(0xFFC00000)) == np.uint32(0x91000000)
    rn = ((nxt >> np.uint32(5)) & np.uint32(31)).astype(np.int64)
    rd2 = (nxt & np.uint32(31)).astype(np.int64)
    sh = ((nxt >> np.uint32(22)) & np.uint32(1)).astype(np.int64)
    imm12 = ((nxt >> np.uint32(10)) & np.uint32(0xFFF)).astype(np.int64)
    pair_ok = is_add & (rn == rd) & (rd2 == rd)
    addrd = page + imm12 + (sh << 12)

    # ADRP-only (for ldr [page,#imm] sites): next is LDR imm
    is_ldr = (nxt & np.uint32(0xFFC00000)) == np.uint32(0xF9400000)
    ldr_imm = (((nxt >> np.uint32(10)) & np.uint32(0xFFF)) << 3).astype(np.int64)
    ldr_rn = ((nxt >> np.uint32(5)) & np.uint32(31)).astype(np.int64)
    ldr_ok = is_ldr & (ldr_rn == rd)
    ldr_addr = page + ldr_imm

    goalset = set(goals)
    goal_arr = np.array(sorted(goalset), dtype=np.int64)
    goalpages = {g & ~0xFFF for g in goals}

    print("== adrp+add exact matches ==")
    for i in np.nonzero(pair_ok & np.isin(addrd, goal_arr))[0]:
        print("  %#x  ->  %#x" % (pc[idx[i]], addrd[i]))
    print("== adrp+ldr (page match) ==")
    for i in np.nonzero(ldr_ok)[0]:
        a = int(ldr_addr[i])
        if a in goalset or (a & ~0xFFF) in goalpages:
            print("  %#x  ldr -> %#x" % (pc[idx[i]], a))

    if not do_disasm:
        return
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    sites = [int(pc[idx[i]]) for i in np.nonzero(pair_ok & np.isin(addrd, goal_arr))[0]]
    sites += [int(pc[idx[i]]) for i in np.nonzero(ldr_ok)[0]
              if int(ldr_addr[i]) in goalset]
    for s in sorted(set(sites)):
        off = s - base
        start = off
        for back in range(off, max(0, off - 0x400), -4):
            w = struct.unpack_from("<I", data, back)[0]
            if (w & 0xFFE0FFE0) == 0xA9806B00 or (w & 0xFFC003E0) == 0xD10003FF:
                start = back
                break
        code = data[start:start + 0x400]
        print("\n== disasm from %#x (xref at %#x) ==" % (base + start, s))
        for ins in md.disasm(code, base + start):
            mark = "  <== xref" if ins.address == s else ""
            print("  %#010x  %-8s %s%s" % (ins.address, ins.mnemonic, ins.op_str, mark))
            if ins.address > s + 0x180:
                break


if __name__ == "__main__":
    main()
