"""Extract com.apple.doorsd.sb from rootfs; list Sandbox dirs in rootfs + SystemOS cryptex."""
import os

from dissect.apfs import APFS

# 1) doorsd.sb from decrypted rootfs
fh = open(r"analysis\OS_141-10105-224.dmg", "rb")
apfs = APFS(fh)
vol = apfs.volumes[0]
node = vol.root
for part in ("System", "Library", "Sandbox", "Profiles"):
    node = node.get(part).inode
print("Sandbox/Profiles entries:")
for de in node.iterdir():
    print("  ", de.name, de.inode.size if de.is_file() else "dir")
    if de.is_file() and de.name.endswith(".sb"):
        data = de.inode.open().read()
        out = os.path.join("analysis", "sandbox_profiles", de.name)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "wb") as f:
            f.write(data)
        print("     saved", len(data), "->", out)
fh.close()

# 2) Sandbox-related paths in the SystemOS cryptex
fh2 = open(r"D:\ios27\SystemOS_141-08646-234.dmg", "rb")
apfs2 = APFS(fh2)
vol2 = apfs2.volumes[0]
print("\nSystemOS cryptex volume:", vol2.name)


def walk(node, prefix="", depth=0, hits=None, budget=200):
    if hits is None:
        hits = []
    if len(hits) >= budget or depth > 4:
        return hits
    try:
        entries = list(node.iterdir())
    except Exception:
        return hits
    for de in entries:
        if len(hits) >= budget:
            return hits
        path = prefix + "/" + de.name
        if "sandbox" in path.lower() or de.name.endswith(".sb"):
            hits.append(path)
        try:
            if de.is_dir():
                walk(de.inode, path, depth + 1, hits, budget)
        except Exception:
            pass
    return hits


hits = walk(vol2.root)
print("cryptex sandbox hits:", len(hits))
for h in hits[:60]:
    print("  ", h)
fh2.close()
