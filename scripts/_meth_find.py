"""Locate selector 'ensureActivationWithCompletionHandler:' in methlist to learn field layout."""
import struct
import sys
sys.path.insert(0, "scripts")
from macho_setup import MachO

m = MachO(r"analysis\rootfs_extract\Applications\Setup.app\Setup")
mn_a, mn_s, mn_f = m.sect("__TEXT", "__objc_methname")
raw = m.raw

targets = [b"ensureActivationWithCompletionHandler:\x00",
           b"activationLockInfoFromDeviceWithCompletion:\x00",
           b"setICloudAppleIdFromActivation:\x00",
           b"setRequireiCloudAnalyticsOptIn:\x00"]
vas = {}
for t in targets:
    i = mn_f
    while True:
        i = raw.find(t, i)
        if i < 0:
            break
        vas[t.decode().rstrip("\x00")] = m.off2va(i)
        i += 1
print("selector VAs:", {k: hex(v) for k, v in vas.items()})

a, s, f = m.sect("__TEXT", "__objc_methlist")
# search for int32 rel: field_va + d == name_va, for every 4-byte aligned field
for name, nva in vas.items():
    hits = []
    for off in range(f, f + s - 4, 4):
        d = struct.unpack_from("<i", raw, off)[0]
        fva = m.off2va(off)
        if fva + d == nva:
            hits.append((hex(fva), hex(d)))
    print(name, "->", hits[:5], "count", len(hits))
