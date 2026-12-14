"""Inspect a Mach-O: load commands, sections, symbol counts."""
import struct
import sys
from pathlib import Path

p = Path(sys.argv[1])
raw = p.read_bytes()
magic = struct.unpack_from("<I", raw, 0)[0]
print("magic %08x" % magic)
ncmds = struct.unpack_from("<I", raw, 16)[0]
sizeofcmds = struct.unpack_from("<I", raw, 20)[0]
print("ncmds", ncmds, "sizeofcmds", sizeofcmds)
o = 32
for _ in range(ncmds):
    cmd, sz = struct.unpack_from("<II", raw, o)
    if cmd == 0x19:  # LC_SEGMENT_64
        name = raw[o + 8:o + 24].split(b"\x00")[0].decode()
        vm, vs, fo, fs = struct.unpack_from("<QQQQ", raw, o + 24)
        nsects = struct.unpack_from("<I", raw, o + 64)[0]
        print("SEG %-16s vm=0x%x vs=0x%x fo=0x%x fs=0x%x nsects=%d" % (name, vm, vs, fo, fs, nsects))
        so = o + 72
        for _s in range(nsects):
            sn = raw[so:so + 16].split(b"\x00")[0].decode()
            sg = raw[so + 16:so + 32].split(b"\x00")[0].decode()
            addr, size = struct.unpack_from("<QQ", raw, so + 32)
            so += 80
            print("    sect %-24s %-10s addr=0x%x size=0x%x" % (sn, sg, addr, size))
    elif cmd == 2:  # LC_SYMTAB
        symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", raw, o + 8)
        print("SYMTAB symoff=0x%x nsyms=%d stroff=0x%x strsize=0x%x" % (symoff, nsyms, stroff, strsize))
    elif cmd == 0x80000022 or cmd == 0x22:  # LC_DYLD_INFO_ONLY
        print("DYLD_INFO cmd=0x%x" % cmd)
    elif cmd == 0x8000001c or cmd == 0x1c:  # LC_FUNCTION_STARTS
        print("FUNCTION_STARTS present")
    o += sz
