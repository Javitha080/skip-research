"""Scan rootfs_extract for raw byte needles; print file + offset."""
import os
import sys

ROOT = r"analysis\rootfs_extract"
NEEDLES = [b"network-security-disabled", b"EnforceValidActivationRecordOverrideValue",
           b"UseFactoryCertificates", b"SkipCertificateValidation"]

hits = {n: [] for n in NEEDLES}
for dirpath, dirnames, filenames in os.walk(ROOT):
    for fn in filenames:
        p = os.path.join(dirpath, fn)
        try:
            if os.path.getsize(p) > 60 * 1024 * 1024:
                continue
            with open(p, "rb") as f:
                data = f.read()
        except OSError:
            continue
        for n in NEEDLES:
            i = data.find(n)
            if i >= 0:
                hits[n].append((p, i))

for n in NEEDLES:
    print("== %s ==" % n.decode())
    for p, i in hits[n]:
        print("   %s @ 0x%x" % (p, i))
    if not hits[n]:
        print("   (none)")
