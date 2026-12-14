from dissect.apfs import APFS

DMG = r"D:\ios27\SystemOS_141-08646-234.dmg"
fh = open(DMG, "rb")
apfs = APFS(fh)
node = apfs.volumes[0].root
for part in ("System", "Library", "Caches", "com.apple.dyld"):
    node = node.get(part).inode
for de in sorted(node.iterdir(), key=lambda d: d.name):
    if de.is_file():
        try:
            size = de.inode.stat().size
        except Exception:
            size = -1
        print("%-52s %12d" % (de.name, size))
fh.close()
