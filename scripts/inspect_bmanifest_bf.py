"""Inspect BuildManifest identity structure to locate BasebandFirmware."""
import json
import plistlib

BMAN = r"C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore\BuildManifest.plist"
with open(BMAN, "rb") as f:
    bm = plistlib.load(f)

ident = bm["BuildIdentities"][0]
print("identity keys:", sorted(ident.keys()))
print("Info keys:", sorted(ident.get("Info", {}).keys()))
man = ident.get("Manifest", {})
print("Manifest keys:", sorted(man.keys()))
bf = man.get("BasebandFirmware", {})
print("Manifest.BasebandFirmware keys:", sorted(bf.keys()))

def show(d, prefix="", depth=0):
    for k in sorted(d):
        v = d[k]
        p = prefix + "/" + k
        if isinstance(v, bytes):
            print("%s%s = data[%d] %s%s" % ("  " * depth, p, len(v),
                                           v.hex()[:48],
                                           "..." if len(v) > 24 else ""))
        elif isinstance(v, dict):
            print("%s%s = dict(%d)" % ("  " * depth, p, len(v)))
            if depth < 3:
                show(v, p, depth + 1)
        else:
            print("%s%s = %r" % ("  " * depth, p, v))

show(bf)
