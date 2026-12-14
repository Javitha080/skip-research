"""Scan the skipped dylddata/readonly/linkedit files for the hotd0g markers."""
from dissect.apfs import APFS

DMG = r"D:\ios27\SystemOS_141-08646-234.dmg"
WANT = [
    b"resolveBookmarkData",
    b"allowFileBookmarksAccess",
    b"VCVoiceShortcutManagerAccessWrapper",
    b"PhotosFileProvider",
]
NAMES = {
    "dyld_shared_cache_arm64e.25.dylddata",
    "dyld_shared_cache_arm64e.26.dyldreadonly",
    "dyld_shared_cache_arm64e.54.dylddata",
    "dyld_shared_cache_arm64e.55.dyldreadonly",
    "dyld_shared_cache_arm64e.77.dylddata",
    "dyld_shared_cache_arm64e.78.dyldreadonly",
    "dyld_shared_cache_arm64e.79.dyldlinkedit",
}

fh = open(DMG, "rb")
apfs = APFS(fh)
node = apfs.volumes[0].root
for part in ("System", "Library", "Caches", "com.apple.dyld"):
    node = node.get(part).inode
for de in node.iterdir():
    if not de.is_file() or de.name not in NAMES:
        continue
    total = {m: 0 for m in WANT}
    try:
        st = de.inode.open()
        while True:
            try:
                chunk = st.read(8 << 20)
            except Exception as e:  # noqa: BLE001
                print(de.name, "read fail:", type(e).__name__)
                break
            if not chunk:
                break
            for m in WANT:
                total[m] += chunk.count(m)
        st.close()
    except Exception as e:  # noqa: BLE001
        print(de.name, "open fail:", e)
        continue
    print("%-44s %s" % (de.name, {m.decode(): c for m, c in total.items() if c} or "none"))
fh.close()
