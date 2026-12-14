"""Shared Mach-O parser for the Setup binary: sections, chained-fixup pointer
decoding, classlist, method lists, CFStrings, function bounds.

Pointer decode rules were derived empirically from the binary's
LC_DYLD_CHAINED_FIXUPS (pointer format 0xc) and validated against
known-good structures (empty cache sentinel, classlist targets landing in
__objc_data, superclass imports resolving to real import-table names).
"""
import struct
from pathlib import Path


class MachO:
    def __init__(self, path):
        self.path = str(path)
        self.raw = Path(path).read_bytes()
        raw = self.raw
        magic = struct.unpack_from("<I", raw, 0)[0]
        assert magic == 0xfeedfacf, hex(magic)
        self.ncmds = struct.unpack_from("<I", raw, 16)[0]
        self.sects = []   # (seg, sect, addr, size, fileoff)
        self.segs = []    # (name, vm, vmsize, fileoff, filesize)
        self.symoff = self.nsyms = self.stroff = self.strsize = None
        self.fixoff = self.fixsz = None
        self.func_starts_off = self.func_starts_sz = None
        o = 32
        for _ in range(self.ncmds):
            cmd, sz = struct.unpack_from("<II", raw, o)
            if cmd == 0x19:
                name = raw[o + 8:o + 24].split(b"\x00")[0].decode()
                vm, vs, fo, fs = struct.unpack_from("<QQQQ", raw, o + 24)
                self.segs.append((name, vm, vs, fo, fs))
                nsects = struct.unpack_from("<I", raw, o + 64)[0]
                so = o + 72
                for _s in range(nsects):
                    sn = raw[so:so + 16].split(b"\x00")[0].decode()
                    sg = raw[so + 16:so + 32].split(b"\x00")[0].decode()
                    addr, size = struct.unpack_from("<QQ", raw, so + 32)
                    sfo = struct.unpack_from("<I", raw, so + 48)[0]
                    self.sects.append((sg, sn, addr, size, sfo))
                    so += 80
            elif cmd == 2:
                self.symoff, self.nsyms, self.stroff, self.strsize = \
                    struct.unpack_from("<IIII", raw, o + 8)
            elif cmd == 0x80000034:
                self.fixoff, self.fixsz = struct.unpack_from("<II", raw, o + 8)
            elif cmd == 0x8000001C:
                self.func_starts_off, self.func_starts_sz = \
                    struct.unpack_from("<II", raw, o + 8)
            o += sz
        self.base = self.segs[0][1] if self.segs[0][0] == "__PAGEZERO" else 0
        # image base = preferred load address of first real segment
        self.imagebase = None
        for n, vm, vs, fo, fs in self.segs:
            if n != "__PAGEZERO":
                self.imagebase = vm - fo
                break
        self._load_fixups()
        self._load_functions()

    # ---------- sections ----------
    def sect(self, seg, name):
        for sg, sn, a, s, f in self.sects:
            if sg == seg and sn == name:
                return (a, s, f)
        raise KeyError(seg + "," + name)

    def va2off(self, va):
        for sg, sn, a, s, f in self.sects:
            if a <= va < a + s:
                return f + (va - a)
        return None

    def off2va(self, off):
        for sg, sn, a, s, f in self.sects:
            if f <= off < f + s:
                return a + (off - f)
        return None

    def cstr(self, va, maxlen=400):
        o = self.va2off(va)
        if o is None:
            return None
        end = self.raw.find(b"\x00", o, o + maxlen)
        if end < 0:
            return None
        return self.raw[o:end].decode("latin1")

    # ---------- chained fixups ----------
    def _load_fixups(self):
        self.imports = []
        if self.fixoff is None:
            return
        ver, starts_off, imports_off, symbols_off, imports_count, ifmt, sfmt = \
            struct.unpack_from("<IIIIIII", self.raw, self.fixoff)
        self.fix_imports_count = imports_count
        self.fix_ifmt = ifmt
        if ifmt == 1:  # DYLD_CHAINED_IMPORT: u32 {lib:8, weak:1, name_off:23}
            for i in range(imports_count):
                v = struct.unpack_from("<I", self.raw,
                                       self.fixoff + imports_off + i * 4)[0]
                name_off = (v >> 9) & 0x7FFFFF
                lib = v & 0xFF
                no = self.fixoff + symbols_off + name_off
                end = self.raw.find(b"\x00", no)
                self.imports.append((self.raw[no:end].decode("latin1"), lib))
        else:
            for i in range(imports_count):
                self.imports.append(("?ifmt%d" % ifmt, 0))

    def decode(self, v, auth=None, bind=None):
        """Decode a raw chained-fixup pointer value to a VA, or
        ('imp', name) for imports."""
        if v == 0:
            return 0
        if auth is None:
            auth = (v >> 63) & 1
        if bind is None:
            bind = (v >> 62) & 1
        if bind:
            # auth-bind: ordinal = low 16 bits (index into imports table)
            # plain-bind: ordinal = low 8 bits
            for mask, sh in (((1 << 16) - 1), 0), (0xFF, 0):
                ordinal = (v >> sh) & mask
                if ordinal < len(self.imports):
                    name = self.imports[ordinal][0]
                    if not name.startswith("?"):
                        return ("imp", name)
            ordinal = v & 0xFFFF
            if ordinal < len(self.imports):
                return ("imp", self.imports[ordinal][0])
            return ("imp", "ordinal%d" % ordinal)
        if auth:
            return self.imagebase + (v & 0xFFFFFFFF)
        return self.imagebase + (v & 0x7FFFFFFFFFF)

    def fix(self, off):
        return struct.unpack_from("<Q", self.raw, off)[0]

    # ---------- function starts ----------
    def _load_functions(self):
        self.funcs = []
        if self.func_starts_off is None:
            return
        blob = self.raw[self.func_starts_off:self.func_starts_off + self.func_starts_sz]
        addr = 0
        i = 0
        while i < len(blob):
            delta = 0
            shift = 0
            while True:
                b = blob[i]
                i += 1
                delta |= (b & 0x7F) << shift
                shift += 7
                if not (b & 0x80):
                    break
            addr += delta
            if addr == 0:
                break
            self.funcs.append(addr)

    def func_bounds(self, va):
        """Return (start, end) of function containing va (or None)."""
        import bisect
        if not self.funcs:
            return None
        i = bisect.bisect_right(self.funcs, va) - 1
        if i < 0:
            return None
        start = self.funcs[i]
        end = self.funcs[i + 1] if i + 1 < len(self.funcs) else \
            self.sect("__TEXT", "__text")[0] + self.sect("__TEXT", "__text")[1]
        if not (start <= va < end):
            return None
        return (start, end)

    # ---------- objc ----------
    def class_names(self):
        a, s, f = self.sect("__TEXT", "__objc_classname")
        out = []
        i = 0
        while i < s:
            end = self.raw.find(b"\x00", f + i)
            if end < 0:
                break
            name = self.raw[f + i:end].decode("latin1")
            if name:
                out.append(name)
            i = end - f + 1
        return out

    def classlist(self):
        """Yield (raw_ptr, decoded_va_or_import)."""
        a, s, f = self.sect("__DATA_CONST", "__objc_classlist")
        for i in range(s // 8):
            v = self.fix(f + i * 8)
            yield v, self.decode(v)

    def class_ro(self, cls_va):
        """Given class object VA, return dict(name, super, meth_va, ...)."""
        co = self.va2off(cls_va)
        if co is None:
            return None
        isa, super_, cache = struct.unpack_from("<QQQ", self.raw, co)
        data = self.fix(co + 32)          # class_data_bits at +32
        ro_va = self.decode(data)
        if isinstance(ro_va, tuple):
            ro_va = self.decode(self.fix(co + 24))
        if not isinstance(ro_va, int) or ro_va == 0:
            ro_va2 = self.decode(self.fix(co + 24))
            if isinstance(ro_va2, int) and self.va2off(ro_va2):
                ro_va = ro_va2
        ro = self.va2off(ro_va) if isinstance(ro_va, int) else None
        if ro is None:
            return None
        flags, istart, isize, reserved = struct.unpack_from("<IIII", self.raw, ro)
        ivl, namep, meth, prot, ivar, prop = struct.unpack_from("<QQQQQQ", self.raw, ro + 16)
        name_va = self.decode(namep)
        name = self.cstr(name_va) if isinstance(name_va, int) else None
        meth_va = self.decode(meth) if meth else 0
        sup_va = self.decode(super_) if super_ else 0
        return dict(cls=cls_va, name=name, super=sup_va, meth=meth_va,
                    meth_raw=meth, super_raw=super_, ro=ro_va, isa=isa,
                    cache=cache, flags=flags, isize=isize)

    def method_list(self, meth_va):
        """Parse a method list -> list of (name, types, imp)."""
        if not meth_va:
            return []
        mo = self.va2off(meth_va)
        if mo is None:
            return []
        entsize_flags, count = struct.unpack_from("<II", self.raw, mo)
        entsize = entsize_flags & 0xFFFF
        rel = bool(entsize_flags & 0x8000)
        out = []
        e = mo + 8
        for _ in range(count):
            if rel:
                nr, tr, ir = struct.unpack_from("<iii", self.raw, e)
                name = self.cstr(meth_va + 8 + nr) if False else self.cstr((e + nr) & 0xFFFFFFFFFFFFFFFF if nr >= 0 else e + nr)
                types = self.cstr(e + 4 + tr)
                imp = e + 8 + ir
            else:
                np_, tp, ip = struct.unpack_from("<QQQ", self.raw, e)
                nva = self.decode(np_)
                name = self.cstr(nva) if isinstance(nva, int) else None
                tva = self.decode(tp)
                types = self.cstr(tva) if isinstance(tva, int) else None
                imp = self.decode(ip)
            out.append((name, types, imp))
            e += entsize
        return out

    def cfstring(self, va):
        o = self.va2off(va)
        if o is None:
            return None
        isa, ptr, length = struct.unpack_from("<QQQ", self.raw, o)
        pva = self.decode(ptr)
        if not isinstance(pva, int):
            return None
        po = self.va2off(pva)
        if po is None:
            return None
        return self.raw[po:po + length].decode("latin1", "replace")

    def symbols(self):
        out = []
        for i in range(self.nsyms):
            n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from(
                "<IBBHQ", self.raw, self.symoff + i * 16)
            no = self.stroff + n_strx
            end = self.raw.find(b"\x00", no)
            out.append((self.raw[no:end].decode("latin1"), n_value, n_sect))
        return out


if __name__ == "__main__":
    import sys
    m = MachO(sys.argv[1] if len(sys.argv) > 1 else
              r"analysis\rootfs_extract\Applications\Setup.app\Setup")
    print("imagebase %#x  imports=%d  funcs=%d" %
          (m.imagebase, len(m.imports), len(m.funcs)))
    print("import sample:", m.imports[:5])
    names = m.class_names()
    print("classname strings:", len(names), "first:", names[:5])
    # classlist -> ro validation
    ok = bad = 0
    for rawv, dec in m.classlist():
        if isinstance(dec, tuple) or dec == 0:
            bad += 1
            continue
        info = m.class_ro(dec)
        if info and info["name"]:
            ok += 1
        else:
            bad += 1
    print("classlist ro parse ok=%d bad=%d" % (ok, bad))
