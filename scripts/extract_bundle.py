"""Extract a directory tree from the decrypted rootfs APFS image."""
import os
import sys

from dissect.apfs import APFS

dmg = r"analysis\OS_141-10105-224.dmg"
src_rel = sys.argv[1] if len(sys.argv) > 1 else "System/Library/Security/Certificates.bundle"
out_rel = sys.argv[2] if len(sys.argv) > 2 else os.path.join("analysis", "rootfs_extract", *src_rel.split("/"))

apfs = APFS(open(dmg, "rb"))
vol = apfs.volumes[0]
node = vol.root
for part in src_rel.split("/"):
    node = node.get(part).inode

os.makedirs(out_rel, exist_ok=True)


def rec(ino, rel):
    n = 0
    for ent in ino.iterdir():
        child = ent.inode
        path = os.path.join(rel, ent.name)
        if child.is_dir():
            os.makedirs(path, exist_ok=True)
            n += rec(child, path)
        elif child.is_file():
            try:
                with child.open() as fh:
                    data = fh.read()
                with open(path, "wb") as f:
                    f.write(data)
                n += 1
            except Exception as e:
                print("skip %s: %s" % (path, e))
    return n


total = rec(node, out_rel)
print("extracted %d files -> %s" % (total, out_rel))
