"""Resolve lockdownd stub symbols from LC_DYLD_CHAINED_FIXUPS.

Maps stub/GOT addresses -> imported symbol names so the comparator at
0x100093f68 (GOT 0x1000d0ed0) can be identified.
"""
import struct

BIN = r"analysis\rootfs_extract\usr\libexec\lockdownd"
d = open(BIN, "rb").read()

# Mach-O header + load commands
ncmds = struct.unpack_from("<I", d, 16)[0]
off = 32
chained = None
symtab = None
segs = {}
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", d, off)
    if cmd == 0x22:  # LC_DYLD_CHAINED_FIXUPS
        dataoff, datasize = struct.unpack_from("<II", d, off + 8)
        chained = (dataoff, datasize)
    elif cmd == 0x2:  # LC_SYMTAB
        symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", d, off + 8)
        symtab = (symoff, nsyms, stroff, strsize)
    elif cmd == 0x19:
        name = d[off + 8 : off + 24].split(b"\x00")[0].decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", d, off + 24)
        segs[name] = (vmaddr, fileoff, filesize)
    off += cmdsize

print("chained fixups:", chained, " symtab:", symtab)

# --- imports ---
dataoff, datasize = chained
base = dataoff
fixups_version, imports_start_off, imports_count, imports_format, symbols_offset = struct.unpack_from(
    "<IIIII", d, base
)
print("imports_start=%#x count=%d format=%d symbols_off=%#x" % (
    imports_start_off, imports_count, imports_format, symbols_offset))


def sym_name(ordinal):
    p = base + symbols_offset
    # ordinal -> Nth C string in symbol pool
    i = 0
    cur = p
    while i <= ordinal:
        e = d.find(b"\x00", cur)
        if i == ordinal:
            return d[cur:e].decode("latin1")
        cur = e + 1
        i += 1
    return "?"


imports = {}
p = base + imports_start_off
for i in range(imports_count):
    if imports_format == 1:  # DYLD_CHAINED_IMPORT
        w = struct.unpack_from("<I", d, p)[0]
        p += 4
        lib_ordinal = (w >> 24) & 0xFF
        weak = (w >> 31) & 1
        name_off = w & 0xFFFFFF
    elif imports_format == 2:  # ADDEND64
        w, addend = struct.unpack_from("<Qq", d, p)
        p += 16
        lib_ordinal = (w >> 24) & 0xFF
        weak = (w >> 31) & 1
        name_off = w & 0xFFFFFF
    else:  # 3 = ADDEND64 + something? treat as 2
        w, addend = struct.unpack_from("<Qq", d, p)
        p += 16
        lib_ordinal = (w >> 24) & 0xFF
        name_off = w & 0xFFFFFF
    nm = d[base + symbols_offset + name_off : d.find(b"\x00", base + symbols_offset + name_off)]
    imports[i] = nm.decode("latin1")

# --- walk chain starting at the GOT page for 0x1000d0ed0 ---
def walk_chain(start_vm, want_vm, max_steps=40000):
    """walk dyld_chained_ptr64_bind links from start_vm."""
    # find file offset of start_vm
    for name, (vmaddr, fileoff, fsize) in segs.items():
        if vmaddr <= start_vm < vmaddr + fsize:
            fo = fileoff + (start_vm - vmaddr)
            break
    else:
        return None
    addr = start_vm
    for _ in range(max_steps):
        if addr == want_vm:
            w = struct.unpack_from("<Q", d, fo)[0]
            # dyld_chained_ptr64_bind: ordinal:24, addend:19, reserved:15, next:12? (bind=1 in bit)
            # layout: bind(1)=bit63? Actually: uint64_t ordinal:24, addend:19, reserved:15, next:12; bind:1
            ordinal = w & 0xFFFFFF
            bind_bit = (w >> 63) & 1
            next_off = (w >> 51) & 0xFFF
            return {"raw": w, "bind": bind_bit, "ordinal": ordinal,
                    "name": imports.get(ordinal, "?"), "next": next_off}
        w = struct.unpack_from("<Q", d, fo)[0]
        bind_bit = (w >> 63) & 1
        next_off = (w >> 51) & 0xFFF
        if next_off == 0:
            return None
        addr += next_off
        fo += next_off
    return None


got_page = 0x1000D0000
for want, lab in ((0x1000D0ED0, "stub 0x93f68 (comparator)"),
                  (0x1000D0EB8, "stub 0x93f38 (dict get?)"),
                  (0x1000D0EC8, "stub 0x93f58 (dict set?)"),
                  (0x1000D0EC0, "stub 0x93f48")):
    r = walk_chain(got_page, want)
    print("%-34s %s" % (lab, r))
