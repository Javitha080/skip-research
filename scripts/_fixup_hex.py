"""Hexdump the chained-fixups starts area to verify struct layout."""
import struct
from pathlib import Path

RAW = Path(r"analysis\rootfs_extract\Applications\Setup.app\Setup").read_bytes()
ncmds = struct.unpack_from("<I", RAW, 16)[0]
o = 32
fix_off = None
for _ in range(ncmds):
    cmd, sz = struct.unpack_from("<II", RAW, o)
    if cmd == 0x80000034:
        fix_off, fix_sz = struct.unpack_from("<II", RAW, o + 8)
    o += sz

blob = RAW[fix_off:fix_off + 0x120]
for i in range(0, len(blob), 16):
    chunk = blob[i:i + 16]
    print("%06x  %-47s %s" % (i, " ".join("%02x" % b for b in chunk),
                              "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)))
