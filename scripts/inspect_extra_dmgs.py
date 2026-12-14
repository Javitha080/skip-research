"""Inspect the three plain IPSW DMGs: fs type, volume name, top-level listing."""
import struct

from dissect.apfs import APFS

FILES = [
    r"D:\ios27\ipsw_extra\141-08824-252.dmg",   # Cryptex1,AppOS
    r"D:\ios27\ipsw_extra\141-09491-250.dmg",   # RestoreRamDisk (variant)
    r"D:\ios27\ipsw_extra\141-10399-248.dmg",   # RestoreRamDisk (production)
]

for path in FILES:
    print("\n=== %s ===" % path)
    with open(path, "rb") as fh:
        head = fh.read(512)
        # UDIF trailer magic at end
        fh.seek(-512, 2)
        tail = fh.read(512)
        print("  head magic: %r  koly(udif): %r" % (head[:8], tail[0x200-32:0x200-28]))
        fh.seek(0)
        try:
            apfs = APFS(fh)
            for vol in apfs.volumes:
                print("  APFS volume: %r" % vol.volume_name)
                root = vol.root
                names = []
                for de in root.iterdir():
                    kind = "d" if de.is_dir() else ("f" if de.is_file() else "?")
                    sz = de.inode.size if de.is_file() else 0
                    names.append((kind, de.name, sz))
                for kind, name, sz in sorted(names)[:60]:
                    print("    %s %-40s %d" % (kind, name, sz))
                if len(names) > 60:
                    print("    ... %d more" % (len(names) - 60))
        except Exception as e:
            print("  APFS parse failed: %s: %s" % (type(e).__name__, e))
            # HFS+ probe: volume header at 1024
            with open(path, "rb") as f2:
                f2.seek(1024)
                vh = f2.read(512)
                sig = vh[:2]
                print("  @1024 sig: %r (HFSX=H+ / HFS=BD)" % sig)
