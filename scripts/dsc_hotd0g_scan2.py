"""Locate hotd0g target code in the 24B156 SystemOS DSC.

Same walk as scripts/dsc_scan.py, but for the VoiceShortcuts /
PhotosFileProvider markers and with per-file context. Reads in 8 MB chunks and
skips unreadable/lzbitmap sub-caches, so a single bad file does not lose the
whole run.

    python scripts/dsc_hotd0g_scan2.py analysis/dsc_hotd0g_hits2.txt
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
]


def key(item):
    n = item[0]
    if "." not in n:
        return (0, 0)
    tail = n.rsplit(".", 1)[-1]
    if tail.isdigit():
        return (1, int(tail))
    return (9, 0)


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else r"analysis\dsc_hotd0g_hits2.txt"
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
        if n.endswith(".symbols") or n.endswith(".atlas"):
            continue
        files.append((n, de.inode))
    files.sort(key=key)
    files = [f for f in files if key(f)[0] <= 1 and key(f)[1] <= 76]
    print("scanning %d files" % len(files), flush=True)

    out = open(out_path, "w", encoding="utf-8")
    totals = {m: 0 for m in MARKERS}
    first = {}
    for name, inode in files:
        try:
            st = inode.open()
            pos = 0
            window = b""
            local = {m: 0 for m in MARKERS}
            while True:
                try:
                    chunk = st.read(8 << 20)
                except Exception as e:  # noqa: BLE001
                    print("  !! read fail in %s at %d: %s" % (name, pos, type(e).__name__), flush=True)
                    break
                if not chunk:
                    break
                buf = window + chunk
                for m in MARKERS:
                    c = buf.count(m)
                    if c:
                        local[m] += c
                        if m not in first:
                            first[m] = (name, pos - len(window) + buf.find(m), bytes(buf))
                window = buf[-256:]
                pos += len(chunk)
            st.close()
        except Exception as e:  # noqa: BLE001
            print("  skip %s: %s" % (name, e), flush=True)
            continue
        hits = ["%s x%d" % (m.decode(), c) for m, c in local.items() if c]
        if hits:
            for m, c in local.items():
                totals[m] += c
            line = "%s  %s" % (name, ", ".join(hits))
            print("  " + line, flush=True)
            out.write(line + "\n")
            for m in (b"resolveBookmarkData", b"allowFileBookmarksAccess"):
                if local[m] and first.get(m, (None,))[0] == name:
                    idx = first[m][2].find(m)
                    win = first[m][2][max(0, idx - 512):idx + 2048]
                    strs = PRINT.findall(win)
                    out.write("    [%s] %s\n" % (
                        m.decode(), b" | ".join(strs[:24]).decode("latin1")))
            out.flush()

    out.write("\n== TOTALS ==\n")
    for m in MARKERS:
        out.write("  %-45s %d\n" % (m.decode(), totals[m]))
    out.close()
    fh.close()
    print("wrote", out_path, flush=True)
    for m in MARKERS:
        print("  %-45s %d" % (m.decode(), totals[m]), flush=True)


if __name__ == "__main__":
    main()
