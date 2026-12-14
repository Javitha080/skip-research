"""Extract analysis-relevant files from the AppOS cryptex and restore ramdisks."""
import os
import struct

from dissect.apfs import APFS

OUT = r"D:\ios27\ipsw_extra\extracted"
TARGETS = {
    # 08824 AppOS cryptex: Safari/web auth stack
    r"D:\ios27\ipsw_extra\141-08824-252.dmg": (
        0,
        [
            "/usr/libexec/AuthenticationServicesAgent",
            "/usr/libexec/webbookmarksd",
            "/usr/libexec/webinspectord",
            "/usr/libexec/passwordbreachd",
            "/usr/libexec/guidedbrowsingd",
        ],
    ),
    # ramdisks: restore tooling (skip = 0x1b)
    r"D:\ios27\ipsw_extra\141-09491-250.dmg": (0x1B, None),  # None = walk & filter
    r"D:\ios27\ipsw_extra\141-10399-248.dmg": (0x1B, None),
}


class OffsetFile:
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


RAMDISK_FILTER = (
    ".plist",
    "AppleDiskImageRepair",
    "asr",
    "mobile_mediator",
    "restored_helper",
    "xpring",
    ".sh",
)


def walk(node, prefix="", hits=None, budget=4000):
    if hits is None:
        hits = []
    if len(hits) >= budget:
        return hits
    try:
        entries = list(node.iterdir())
    except Exception:
        return hits
    for de in entries:
        if len(hits) >= budget:
            return hits
        path = prefix + "/" + de.name
        try:
            if de.is_dir():
                walk(de.inode, path, hits, budget)
            elif de.is_file():
                hits.append((path, de.inode))
        except Exception:
            pass
    return hits


def save(path, data):
    dst = os.path.join(OUT, path.lstrip("/").replace("/", os.sep))
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with open(dst, "wb") as f:
        f.write(data)


def main():
    for src, (skip, targets) in TARGETS.items():
        name = os.path.basename(src)
        print("===", name)
        fh = OffsetFile(src, skip) if skip else open(src, "rb")
        apfs = APFS(fh)
        vol = apfs.volumes[0]
        if targets:
            for t in targets:
                node = vol.root
                try:
                    for part in t.strip("/").split("/"):
                        node = node.get(part).inode
                    data = node.open().read() if node.is_file() else b""
                    save(name + t, data)
                    print("  saved", t, len(data))
                except Exception as e:
                    print("  miss", t, e)
        else:
            hits = walk(vol.root)
            print("  files:", len(hits))
            for path, ino in hits:
                low = path.lower()
                if any(f.lower() in low for f in RAMDISK_FILTER) and ino.size < 20 * 1024 * 1024:
                    try:
                        data = ino.open().read()
                        save(name + path, data)
                    except Exception:
                        pass
        fh.close()
    print("done ->", OUT)


if __name__ == "__main__":
    main()
