import struct, sys
sys.path.insert(0, "scripts")
import macho_info as mi

path = sys.argv[1]
d, segs, symtab, dyld_info, dylibs, uuid = mi.parse(path)
vmap = [(n, v, v + vs, fo, fs) for n, v, vs, fo, fs, _ in segs]

def vm2off(vm):
    for _, a, b, fo, fs in vmap:
        if a <= vm < b:
            rel = vm - a
            if rel < fs:
                return fo + rel
    return None

for sn, segn, addr, size in [s for g in segs for s in g[5]]:
    if sn.startswith("__objc_classlist"):
        print("classlist sect", sn, hex(addr), size)
        for i in range(0, size, 8):
            o = vm2off(addr + i)
            print(" entry off", o, "raw", d[o:o+8].hex(), "ptr", hex(mi.u64(d, o)))
            cls_ptr = mi.u64(d, o)
            co = vm2off(cls_ptr)
            print("  co", co)
            if co is None: continue
            print("  class name ptr", hex(mi.u64(d, co + 32)), "data", hex(mi.u64(d, co+40)))
            # print first 48 bytes of class object
            print("  raw:", d[co:co+48].hex())
