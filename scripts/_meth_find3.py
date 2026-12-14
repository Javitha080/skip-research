"""Comprehensive: where do these4 selectors get referenced? (qword/int32 scans)"""
import struct
import sys
sys.path.insert(0, "scripts")
from macho_setup import MachO

m = MachO(r"analysis\rootfs_extract\Applications\Setup.app\Setup")
raw = m.raw
targets = ["ensureActivationWithCompletionHandler:",
           "activationLockInfoFromDeviceWithCompletion:",
           "setICloudAppleIdFromActivation:",
           "setRequireiCloudAnalyticsOptIn:"]
mn_a, mn_s, mn_f = m.sect("__TEXT", "__objc_methname")
vas = {}
for t in targets:
    b = t.encode() + b"\x00"
    hits = []
    i = mn_f
    while True:
        i = raw.find(b, i)
        if i < 0:
            break
        hits.append(m.off2va(i))
        i += 1
    vas[t] = hits
    print(t, [hex(x) for x in hits])

# scan methlist as absolute qwords
a, s, f = m.sect("__TEXT", "__objc_methlist")
for name, nvas in vas.items():
    for nva in nvas:
        q = [hex(m.off2va(o)) for o in range(f, f + s - 8, 8)
             if struct.unpack_from("<Q", raw, o)[0] == nva]
        print("abs qword refs in methlist:", name, q)

# whole-file int32 relative from every 4-aligned offset in methlist -> target in methname?
for name, nvas in vas.items():
    for nva in nvas:
        rels = []
        for o in range(f, f + s - 4, 4):
            d = struct.unpack_from("<i", raw, o)[0]
            if m.off2va(o) + d == nva:
                rels.append(hex(m.off2va(o)))
        print("rel refs in methlist:", name, rels[:6], len(rels))

# selrefs
sa, ss, sf = m.sect("__DATA", "__objc_selrefs")
for name, nvas in vas.items():
    for nva in nvas:
        refs = [hex(m.off2va(o)) for o in range(sf, sf + ss - 8, 8)
                if struct.unpack_from("<Q", raw, o)[0] == nva]
        # selrefs are fixup-encoded; decode instead
        refs2 = []
        for o in range(sf, sf + ss - 8, 8):
            v = struct.unpack_from("<Q", raw, o)[0]
            if m.decode(v) == nva:
                refs2.append(hex(m.off2va(o)))
        print("selrefs:", name, refs2)
