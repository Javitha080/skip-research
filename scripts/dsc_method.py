"""Locate and disassemble an ObjC method inside the SystemOS DSC.

Resolves sub-cache headers to build a vmaddr<->(file,fileoff) table, finds an
ObjC method by name via relative method lists, and disassembles its IMP with
capstone. `ldr` instructions that load from __objc_selrefs are resolved to the
selector name so gating checks are visible.

Usage:
  python dsc_method.py "<method substring>" [--cache dyld_shared_cache_arm64e.44]
"""
import struct
import sys

from dissect.apfs import APFS
import capstone

DMG = r"D:\ios27\SystemOS_141-08646-234.dmg"

_cache_data = {}
_mappings = []  # (vmaddr, size, fileoff, name)


def load_cache(name):
    if name in _cache_data:
        return _cache_data[name]
    fh = open(DMG, "rb")
    apfs = APFS(fh)
    node = apfs.volumes[0].root
    for part in ("System", "Library", "Caches", "com.apple.dyld"):
        node = node.get(part).inode
    target = None
    for de in node.iterdir():
        if de.is_file() and de.name == name:
            target = de
            break
    if target is None:
        raise SystemExit("cache not found: " + name)
    st = target.inode.open()
    chunks = []
    while True:
        b = st.read(1 << 24)
        if not b:
            break
        chunks.append(b)
    st.close()
    data = b"".join(chunks)
    _cache_data[name] = data
    # parse mappings
    if data[:15] == b"dyld_v1  arm64e":
        moff, mcnt = struct.unpack_from("<II", data, 0x10)
        for i in range(mcnt):
            addr, size, foff, _maxp, _initp = struct.unpack_from(
                "<QQQII", data, moff + i * 32)
            _mappings.append((addr, size, foff, name))
    return data


def vm2off(vm):
    for addr, size, foff, name in _mappings:
        if addr <= vm < addr + size:
            return name, foff + (vm - addr)
    return None, None


def off2vm(name, off):
    for addr, size, foff, n in _mappings:
        if n == name and foff <= off < foff + size:
            return addr + (off - foff)
    return None


def read_vm(vm, n):
    name, off = vm2off(vm)
    if name is None:
        return None
    return _cache_data[name][off:off + n]


def cstr_vm(vm, limit=200):
    name, off = vm2off(vm)
    if name is None:
        return None
    d = _cache_data[name]
    end = d.find(b"\x00", off, off + limit)
    if end < 0:
        end = off + limit
    return d[off:end].decode("latin1")


def find_method(name_sub, cache_hint=None):
    """Find ObjC method whose name contains name_sub (relative method lists)."""
    caches = [cache_hint] if cache_hint else list(_cache_data)
    needle = name_sub.encode() + b"\x00"
    for cname in caches:
        data = _cache_data[cname]
        # methname strings (method list stores bare name, e.g. 'resolveBookmarkData:completion:')
        for mo_start in _iter(data, needle):
            sv = off2vm(cname, mo_start)
            if sv is None:
                continue
            # relative method_t: int32 nameOff at entry start: entry + nameOff == sv
            # scan candidates: positions p where int32(data[p:]) == sv - p
            # optimize: only check p in 4-byte steps across the cache once
            # (single pass computing p+v == sv)
            pass
    return None


def _iter(data, needle):
    pos = data.find(needle)
    while pos >= 0:
        yield pos
        pos = data.find(needle, pos + 1)


def find_method_rel(name_sub):
    """One-pass relative-method-list search across all loaded caches."""
    needle = name_sub.encode() + b"\x00"
    results = []
    for cname, data in _cache_data.items():
        pos = data.find(needle)
        while pos >= 0:
            sv = off2vm(cname, pos)
            if sv is not None:
                # search for int32 v at 4-aligned p with p + v == sv
                # scan backwards window is unknown; do full pass on ints
                # (fast enough: single pass, check every 4 bytes)
                n = len(data) - 8
                # only search within this cache
                for p in range(0, n, 4):
                    v = struct.unpack_from("<i", data, p)[0]
                    if p + v == sv:
                        # candidate method_t entry at p: name@p, types@p+4, imp@p+8
                        tv = struct.unpack_from("<i", data, p + 4)[0]
                        iv = struct.unpack_from("<i", data, p + 8)[0]
                        types_vm = off2vm(cname, p + 4) + tv
                        imp_vm = off2vm(cname, p + 8) + iv
                        tname = cstr_vm(types_vm, 80)
                        if tname and tname[0] in "v@VvBQIqfd@!":
                            results.append({
                                "name_vm": sv, "entry_off": p, "cache": cname,
                                "types": tname, "imp": imp_vm,
                            })
            pos = data.find(needle, pos + 1)
    return results


def selref_targets(cache_name, vm):
    """vm is address of a __objc_selrefs slot; returns selector name."""
    return cstr_vm(struct.unpack("<Q", read_vm(vm, 8))[0])


def disasm(imp_vm, count=120):
    name, off = vm2off(imp_vm)
    if name is None:
        print("IMP vmaddr not mapped: %#x" % imp_vm)
        return
    code = _cache_data[name][off:off + 0x600]
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = False
    lines = []
    for i, ins in enumerate(md.disasm(code, imp_vm)):
        lines.append((ins.address, ins.mnemonic, ins.op_str))
        if i >= count:
            break
    for addr, mn, op in lines:
        note = ""
        # resolve adrp+ldr selref pattern: ldr Xt, [Xn, #imm] -> try selref
        if mn == "ldr" and "[" in op:
            try:
                base, imm = op.split(",")[-1].strip().strip("[]").split("#")
                base = base.strip()
                immv = int(imm, 0)
                # find previous adrp defining base reg
                regval = None
                for a2, m2, o2 in reversed(lines):
                    if m2 == "adrp" and o2.startswith(base + " "):
                        regval = int(o2.split(",")[1].strip().lstrip("#"), 0)
                        break
                    if m2 in ("mov", "add") and o2.startswith(base + " ") and "#" in o2:
                        try:
                            regval = int(o2.split("#")[-1], 0)
                            break
                        except ValueError:
                            pass
                if regval is not None:
                    tgt = (regval & ~0xFFF) + immv
                    nm, _o = vm2off(tgt)
                    if nm and ("selref" in nm or True):
                        s = selref_targets(nm, tgt) if _o is not None else None
                        # selref slot value -> selector string
                        if s:
                            note = "   ; sel -> %s" % s
                        else:
                            raw = read_vm(tgt, 8)
                            if raw:
                                v = struct.unpack("<Q", raw)[0]
                                sv = cstr_vm(v, 80)
                                if sv and sv.isprintable() and len(sv) > 2:
                                    note = "   ; ptr -> %s" % sv
            except Exception:
                pass
        if mn == "bl" or mn == "b":
            note += ""
        print("%#010x  %-8s %s%s" % (addr, mn, op, note))


def main():
    name_sub = sys.argv[1]
    hint = None
    if "--cache" in sys.argv:
        hint = sys.argv[sys.argv.index("--cache") + 1]
    # preload: the named cache + any needed for strings; start with hint or .44/.26
    for c in ([hint] if hint else []) + ["dyld_shared_cache_arm64e.44",
                                         "dyld_shared_cache_arm64e.26.dyldreadonly"]:
        if c:
            load_cache(c)
            print("loaded", c, len(_cache_data[c]))
    res = find_method_rel(name_sub)
    if not res:
        print("no relative-method-list match; trying selector-string xref only")
        return
    for r in res:
        print("\n== match: %s  types=%r  imp=%#x (entry in %s @%#x) ==" % (
            name_sub, r["types"], r["imp"], r["cache"], r["entry_off"]))
        disasm(r["imp"])


if __name__ == "__main__":
    main()
