"""Scan the SystemOS DSC (in-place via dissect.apfs) for hotd0g target symbols.

hotd0g = sandbox escape via siriactionsd's
`-[VCVoiceShortcutManagerAccessWrapper resolveBookmarkData:completion:]`
(missing allowFileBookmarksAccess gate) chained with PhotosFileProvider
path traversal. This script checks whether those strings/symbols exist in
iOS 27.2.1 (24B156) and which sub-cache holds them.

Usage: python dsc_hotd0g_scan.py [outfile]
"""
import re
import sys

from dissect.apfs import APFS

DMG = r"D:\ios27\SystemOS_141-08646-234.dmg"
PRINT = re.compile(rb"[\x20-\x7e]{6,}")

MARKERS = [
    b"resolveBookmarkData",
    b"allowFileBookmarksAccess",
    b"VCVoiceShortcutManagerAccessWrapper",
    b"VCVoiceShortcutManagerXPCInterface",
    b"com.apple.siri.VoiceShortcuts.xpc",
    b"resolveFilePath",
    b"PhotosFileProvider",
    b"wf_fileIsWritable",
    b"startAccessingSecurityScopedResource",
]


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else r"analysis\dsc_hotd0g_hits.txt"
    fh = open(DMG, "rb")
    apfs = APFS(fh)
    node = apfs.volumes[0].root
    for part in ("System", "Library", "Caches", "com.apple.dyld"):
        node = node.get(part).inode

    files = []
    for de in node.iterdir():
        if not de.is_file():
            continue
        n = de.name
        # readable sub-caches: .01 .. .76 (lzbitmap ones raise StopIteration)
        if n.startswith("dyld_shared_cache_arm64e.") and ".dyld" not in n:
            files.append((n, de.inode))

    files.sort(key=lambda t: t[0])
    fh_out = open(out_path, "w", encoding="utf-8")
    total = {m: 0 for m in MARKERS}
    for name, inode in files:
        try:
            st = inode.open()
            chunks = []
            while True:
                b = st.read(1 << 24)
                if not b:
                    break
                chunks.append(b)
            data = b"".join(chunks)
            try:
                st.close()
            except Exception:
                pass
        except Exception as e:
            fh_out.write("!! read fail in %s: %r\n" % (name, e))
            continue
        hits = []
        for m in MARKERS:
            c = data.count(m)
            if c:
                total[m] += c
                hits.append("%s x%d" % (m.decode(), c))
        if hits:
            fh_out.write("%s  %s\n" % (name, ", ".join(hits)))
            # dump context for the two decisive markers
            for m in (b"resolveBookmarkData", b"allowFileBookmarksAccess"):
                for mo in list(re.finditer(re.escape(m), data))[:4]:
                    win = data[mo.start():mo.start() + 240]
                    strs = PRINT.findall(win)
                    fh_out.write("    [%s] %s\n" % (
                        m.decode(), b" | ".join(strs[:8]).decode("latin1")))
        fh_out.flush()

    fh_out.write("\n== TOTALS ==\n")
    for m in MARKERS:
        fh_out.write("  %-45s %d\n" % (m.decode(), total[m]))
    fh_out.close()
    print("wrote", out_path)
    for m in MARKERS:
        print("  %-45s %d" % (m.decode(), total[m]))


if __name__ == "__main__":
    main()
