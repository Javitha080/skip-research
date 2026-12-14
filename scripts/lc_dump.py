"""Dump load commands + section map of a Mach-O (64-bit)."""
import struct, sys

d = open(sys.argv[1], "rb").read()
ncmds = struct.unpack_from("<I", d, 16)[0]
off = 32
LCN = {0x19: "LC_SEGMENT_64", 0x2: "LC_SYMTAB", 0xB: "LC_DYSYMTAB", 0xC: "LC_LOAD_DYLIB",
       0x80000022: "LC_DYLD_INFO_ONLY", 0x22: "LC_DYLD_INFO", 0x80000034: "LC_DYLD_CHAINED_FIXUPS",
       0x80000028: "LC_DYLD_EXPORTS_TRIE", 0x1D: "LC_CODE_SIGNATURE", 0x26: "LC_FUNCTION_STARTS",
       0x32: "LC_BUILD_VERSION", 0x8000001C: "LC_MAIN", 0x1B: "LC_UUID", 0x29: "LC_DATA_IN_CODE",
       0x8000001F: "LC_DYLD_ENVIRONMENT", 0x80000018: "LC_RPATH", 0x1A: "LC_ENCRYPTION_INFO_64",
       0x2C: "LC_ENCRYPTION_INFO_64", 0x24: "LC_VERSION_MIN_IPHONEOS"}
for _ in range(ncmds):
    cmd, sz = struct.unpack_from("<II", d, off)
    name = LCN.get(cmd, hex(cmd))
    extra = ""
    if cmd == 0x19:
        sec = d[off+8:off+24].split(b"\x00")[0].decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", d, off+24)
        nsects = struct.unpack_from("<I", d, off+64)[0]
        print("%s %s vm=0x%x file=%d..%d nsects=%d" % (name, sec, vmaddr, fileoff, fileoff+filesize, nsects))
        so = off + 72
        for _s in range(nsects):
            sn = d[so:so+16].split(b"\x00")[0].decode()
            segn = d[so+16:so+32].split(b"\x00")[0].decode()
            addr, size = struct.unpack_from("<QQ", d, so+32)
            fo = struct.unpack_from("<I", d, so+48)[0]
            print("    %-28s %-16s vm=0x%x size=0x%x file=%d" % (sn, segn, addr, size, fo))
            so += 80
    elif cmd == 0x2:
        symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", d, off+8)
        print("%s symoff=%d nsyms=%d stroff=%d strsize=%d" % (name, symoff, nsyms, stroff, strsize))
    elif cmd == 0x80000034:
        dataoff, datasize = struct.unpack_from("<II", d, off+8)
        print("%s dataoff=%d datasize=%d" % (name, dataoff, datasize))
    elif cmd in (0x22, 0x80000022):
        print("%s bind=%d,%d lazy=%d,%d export=%d,%d" % (name,
              struct.unpack_from("<I", d, off+8)[0], struct.unpack_from("<I", d, off+12)[0],
              struct.unpack_from("<I", d, off+24)[0], struct.unpack_from("<I", d, off+28)[0],
              struct.unpack_from("<I", d, off+32)[0], struct.unpack_from("<I", d, off+36)[0]))
    else:
        print("%s size=%d" % (name, sz))
    off += sz
