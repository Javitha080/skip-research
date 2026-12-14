"""List contents of the three plain IPSW DMGs (AppOS cryptex + 2 restore ramdisks).
08824 = plain APFS from offset 0; ramdisks = IM4P 'rdsk' with APFS payload @0x1b."""
import sys

from dissect.apfs import APFS

FILES = [
    (r"D:\ios27\ipsw_extra\141-08824-252.dmg", 0, "Cryptex1,AppOS"),
    (r"D:\ios27\ipsw_extra\141-09491-250.dmg", 0x1B, "RestoreRamDisk (variant ids 2/3/5)"),
    (r"D:\ios27\ipsw_extra\141-10399-248.dmg", 0x1B, "RestoreRamDisk (production id 0)"),
]


class OffsetFile:
    """File-view starting at `offset` (for IM4P-wrapped payloads)."""

    def __init__(self, path, offset):
        self._f = open(path, "rb")
        self._base = offset
        self._pos = 0
        self._f.seek(0, 2)
        self._size = self._f.tell() - offset

    def seek(self, off, whence=0):
        if whence == 0:
            self._pos = off
        elif whence == 1:
            self._pos += off
        else:
            self._pos = self._size + off
        return self._pos

    def tell(self):
        return self._pos

    def read(self, n=-1):
        if n < 0:
            n = self._size - self._pos
        self._f.seek(self._base + self._pos)
        data = self._f.read(n)
        self._pos += len(data)
        return data

    def close(self):
        self._f.close()


def list_tree(root, prefix="", depth=0, max_depth=2, out=None, budget=200):
    if out is None:
        out = []
    if depth > max_depth or len(out) >= budget:
        return out
    try:
        entries = sorted(root.iterdir(), key=lambda de: de.name)
    except Exception as e:
        out.append("%s[iterdir fail: %s]" % (prefix, e))
        return out
    for de in entries:
        if len(out) >= budget:
            out.append("%s..." % prefix)
            return out
        try:
            if de.is_dir():
                out.append("%s%s/" % (prefix, de.name))
                list_tree(de.inode, prefix + "  ", depth + 1, max_depth, out, budget)
            elif de.is_file():
                out.append("%s%s  (%d)" % (prefix, de.name, de.inode.size))
            else:
                out.append("%s%s" % (prefix, de.name))
        except Exception as e:
            out.append("%s%s [err %s]" % (prefix, de.name, e))
    return out


def main():
    out_path = r"analysis\extra_dmg_listing.txt"
    lines = []
    for path, skip, label in FILES:
        lines.append("=== %s  (%s, skip=%#x) ===" % (path.rsplit("\\", 1)[-1], label, skip))
        src = OffsetFile(path, skip) if skip else open(path, "rb")
        try:
            apfs = APFS(src)
            lines.append("container: block_size=%d block_count=%d (%d bytes)"
                         % (apfs.block_size, apfs.block_count,
                            apfs.block_size * apfs.block_count))
            for vol in apfs.volumes:
                lines.append("volume: %r  sealed=%s encrypted=%s"
                             % (vol.name, vol.is_sealed, vol.is_encrypted))
                for l in list_tree(vol.root, "  ", 0, 2, None, 240):
                    lines.append("  " + l)
        except Exception as e:
            lines.append("PARSE FAIL: %s: %s" % (type(e).__name__, e))
        lines.append("")
        print(lines[-2] if len(lines) >= 2 else "")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print("wrote", out_path, "(%d lines)" % len(lines))


if __name__ == "__main__":
    main()
