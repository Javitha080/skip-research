"""Mach-O introspection: imported symbols, ObjC class/method list, segments.

Gives the real attack surface of a binary:
  - dyld bind imports (which libc/libSystem/Security primitives it can reach)
  - ObjC classes + methods (the XPC/daemon API surface)
  - segment/section layout (for overflow reachability)

Usage: python macho_info.py <binary> [--imports] [--objc] [--seg]
"""
import struct
import sys

MH_MAGIC_64 = 0xfeedfacf
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_LOAD_DYLIB = 0xC
LC_LOAD_DYLINKER = 0xE
LC_DYLD_INFO_ONLY = 0x80000022
LC_DYLD_INFO = 0x22
LC_FUNCTION_STARTS = 0x26
LC_DATA_IN_CODE = 0x29
LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION_INFO_64 = 0x2C
LC_UUID = 0x1B
LC_BUILD_VERSION = 0x32
LC_SYMTAB = 0x2

BIND_OPCODE = {
    0x00: "DONE", 0x10: "SET_DYLIB_ORDINAL_IMM", 0x20: "SET_DYLIB_ORDINAL_ULEB",
    0x30: "SET_ADDEND_SLEB", 0x40: "SET_SYMBOL_TRAILING_FLAGS_IMM",
    0x50: "SET_TYPE_IMM", 0x60: "SET_ADDEND_SLEB", 0x70: "SET_SEGMENT_AND_OFFSET_ULEB",
    0x80: "ADD_ADDR_ULEB", 0x90: "DO_BIND_ADD_ADDR_ULEB",
    0xA0: "DO_BIND_ADD_ADDR_IMM_SCALED", 0xB0: "DO_BIND_ULEB_TIMES_SKIPPING_ULEB",
    0xC0: "BIND_OPCODE_THREADED",
}


def u32(d, o):
    return struct.unpack_from("<I", d, o)[0]


def u64(d, o):
    return struct.unpack_from("<Q", d, o)[0]


def read_cstr(d, o):
    end = d.find(b"\x00", o)
    return d[o:end].decode("latin1") if end >= 0 else ""


def uleb(d, o):
    r = 0
    s = 0
    while True:
        b = d[o]
        o += 1
        r |= (b & 0x7F) << s
        s += 7
        if not (b & 0x80):
            return r, o


def parse(path):
    d = open(path, "rb").read()
    if u32(d, 0) != MH_MAGIC_64:
        print("not a 64-bit Mach-O: %08x" % u32(d, 0))
        return
    ncmds = u32(d, 16)
    off = 32
    segs = []
    symtab = None
    dyld_info = None
    dylibs = []
    uuid = None
    for _ in range(ncmds):
        cmd = u32(d, off)
        sz = u32(d, off + 4)
        if cmd == LC_SEGMENT_64:
            name = read_cstr(d, off + 8)
            vmaddr = u64(d, off + 24)
            vmsize = u64(d, off + 32)
            fileoff = u64(d, off + 40)
            filesize = u64(d, off + 48)
            nsects = u32(d, off + 64)
            sects = []
            so = off + 72
            for _s in range(nsects):
                sn = read_cstr(d, so)
                segn = read_cstr(d, so + 16)
                addr = u64(d, so + 32)
                size = u64(d, so + 40)
                sects.append((sn, segn, addr, size))
                so += 80
            segs.append((name, vmaddr, vmsize, fileoff, filesize, sects))
        elif cmd == LC_SYMTAB:
            symtab = (u32(d, off + 8), u32(d, off + 12),
                      u32(d, off + 16), u32(d, off + 20))
        elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            dyld_info = {
                "bind_off": u32(d, off + 8), "bind_size": u32(d, off + 12),
                "bind_rebase_off": u32(d, off + 40), "bind_rebase_size": u32(d, off + 44),
                "weak_bind_off": u32(d, off + 16), "weak_bind_size": u32(d, off + 20),
                "lazy_bind_off": u32(d, off + 24), "lazy_bind_size": u32(d, off + 28),
                "export_off": u32(d, off + 32), "export_size": u32(d, off + 36),
            }
        elif cmd in (LC_LOAD_DYLIB, 0x80000018, 0x8000001F, 0x8000001C):
            # dylib.name is an OFFSET relative to the start of this load command
            name_off = u32(d, off + 8)
            dylibs.append(read_cstr(d, off + name_off))
        elif cmd == LC_UUID:
            uuid = d[off + 8:off + 24].hex()
        off += sz
    return d, segs, symtab, dyld_info, dylibs, uuid


def symtab_imports(d, symtab):
    """Imports = undefined + external symbols in the symbol table.

    More reliable than bind-opcode parsing on modern binaries, which use
    LC_DYLD_CHAINED_FIXUPS and emit no classic bind stream.
    """
    if not symtab:
        return set(), set()
    symoff, nsyms, stroff, strsize = symtab
    ext = set()
    undef_ext = set()
    for i in range(nsyms):
        o = symoff + i * 16
        if o + 16 > len(d):
            break
        n_strx = u32(d, o)
        n_type = d[o + 4]
        n_sect = d[o + 5]
        n_desc = struct.unpack_from("<h", d, o + 6)[0]
        is_ext = bool(n_type & 0x01)
        kind = n_type & 0x0E
        if not is_ext:
            continue
        s = stroff + n_strx
        if s >= len(d):
            continue
        name = read_cstr(d, s)
        if not name:
            continue
        ext.add(name)
        # N_UNDF (0) with a non-zero value = dyld-assigned, i.e. an import
        if kind == 0x0 and n_sect == 0 and (n_desc & 0x8000 or True):
            if name and not name.startswith("dyld_"):
                undef_ext.add(name)
    return ext, undef_ext


def imports(d, segs, symtab, dyld_info):
    """Collect imported symbol names from the bind opcodes."""
    names = set()
    for key in ("bind_off", "weak_bind_off", "lazy_bind_off"):
        o = dyld_info[key]
        size = dyld_info[key.replace("_off", "_size")]
        if not o or not size:
            continue
        end = o + size
        sym = None
        while o < end:
            b = d[o]
            o += 1
            op = b & 0xF0
            imm = b & 0x0F
            if op == 0x00:      # DONE
                sym = None
            elif op == 0x10:    # SET_DYLIB_ORDINAL_IMM
                pass
            elif op == 0x20:
                _, o = uleb(d, o)
            elif op == 0x30:
                _, o = uleb(d, o)
            elif op == 0x40:    # SET_SYMBOL_TRAILING_FLAGS_IMM
                end2 = d.find(b"\x00", o)
                sym = d[o:end2].decode("latin1", "replace")
                o = end2 + 1
            elif op == 0x50:
                pass
            elif op == 0x60:
                _, o = uleb(d, o)
            elif op == 0x70:
                _, o = uleb(d, o)
            elif op == 0x80:
                _, o = uleb(d, o)
            elif op == 0x90:
                _, o = uleb(d, o)
                if sym:
                    names.add(sym)
            elif op == 0xA0:
                _, o = uleb(d, o)
                if sym:
                    names.add(sym)
            elif op == 0xB0:
                _, o = uleb(d, o)
                _, o = uleb(d, o)
                if sym:
                    names.add(sym)
            elif op == 0xC0:
                _, o = uleb(d, o)
            else:
                break
        # lazy binds end each entry with DONE; capture on DO_BIND too
    return names


def objc_methods(d, segs):
    """Walk __objc_classlist -> class_ro -> methods."""
    sect = None
    for sn, segn, addr, size in [s for g in segs for s in g[5]]:
        if sn.startswith("__objc_classlist"):
            sect = (addr, size)
            break
    if not sect:
        return []
    # map vmaddr -> file offset
    vmap = []
    for name, vmaddr, vmsize, fileoff, filesize, _ in segs:
        vmap.append((vmaddr, vmaddr + vmsize, fileoff, filesize))

    def vm2off(vm):
        for a, b, fo, fs in vmap:
            if a <= vm < b:
                rel = vm - a
                if rel < fs:
                    return fo + rel
        return None

    addr, size = sect
    out = []
    seen_cls = set()
    for i in range(0, size, 8):
        o = vm2off(addr + i)
        if o is None or o + 8 > len(d):
            continue
        cls_ptr = u64(d, o)
        co = vm2off(cls_ptr)
        if co is None or co + 40 > len(d):
            continue
        data_ptr = u64(d, co + 32) & ~7   # class_ro (low bits are fast flags)
        do = vm2off(data_ptr)
        if do is None or do + 40 > len(d):
            continue
        # class_ro_t: flags(4) instanceStart(4) instanceSize(4) reserved(4)
        #             ivarLayout(8) name(8) baseMethods(8) baseProtocols(8) ...
        base_methods = u64(d, do + 24)   # baseMethodList
        name_ptr = u64(d, do + 16)
        no = vm2off(name_ptr)
        cls_name = read_cstr(d, no) if no else "?"
        if cls_name in seen_cls:
            continue
        seen_cls.add(cls_name)
        methods = []
        if base_methods:
            mo = vm2off(base_methods)
            if mo is not None:
                entsize_raw = u32(d, mo)
                count = u32(d, mo + 4)
                relative = bool(entsize_raw & 0x80000000)
                entsize = entsize_raw & 0x7FFFFFFF
                if entsize == 0:
                    entsize = 12
                for m in range(count):
                    p = mo + 8 + m * entsize
                    if p + 12 > len(d):
                        break
                    if relative:
                        name_off = struct.unpack_from("<i", d, p)[0]
                        type_off = struct.unpack_from("<i", d, p + 4)[0]
                        so = p + name_off
                        to = p + type_off
                        sel = read_cstr(d, so) if 0 <= so < len(d) else "?"
                        typ = read_cstr(d, to) if 0 <= to < len(d) else ""
                    else:
                        types_ptr = u64(d, p)
                        sel_ptr = u64(d, p + 8)
                        to = vm2off(types_ptr)
                        so = vm2off(sel_ptr)
                        sel = read_cstr(d, so) if so else "?"
                        typ = read_cstr(d, to) if to else ""
                    methods.append((sel, typ))
        out.append((cls_name, methods))
    return out


def main():
    args = sys.argv[1:]
    path = args[0]
    flags = set(a for a in args[1:] if a.startswith("--"))
    r = parse(path)
    if not r:
        return 1
    d, segs, symtab, dyld_info, dylibs, uuid = r
    print("== segments ==")
    for name, vmaddr, vmsize, fileoff, filesize, sects in segs:
        print("  %-20s vm=0x%x size=0x%x file=%d..%d" %
              (name, vmaddr, vmsize, fileoff, fileoff + filesize))
        for sn, segn, a, sz in sects:
            if sn.startswith("__objc") or sn in ("__cstring", "__const", "__unwind_info"):
                print("      %-24s 0x%x 0x%x" % (sn, a, sz))
    if "--dylibs" in flags or not flags:
        print("\n== linked dylibs (%d) ==" % len(dylibs))
        for x in dylibs:
            print("  ", x)
    if "--imports" in flags or not flags:
        imps = set()
        if symtab:
            _all, undef = symtab_imports(d, symtab)
            imps |= undef
        if dyld_info and not imps:
            imps = imports(d, segs, symtab, dyld_info)
        print("\n== imports (%d) ==" % len(imps))
        for x in sorted(imps):
            print("  ", x)
    if "--objc" in flags:
        cls = objc_methods(d, segs)
        print("\n== objc classes (%d) ==" % len(cls))
        for name, meths in cls:
            print("  [%s] %d methods" % (name, len(meths)))
            for sel, typ in meths:
                print("      -%s  %s" % (sel, typ))
    return 0


if __name__ == "__main__":
    sys.exit(main())
