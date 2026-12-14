"""Find the selectors as absolute pointers (methlist in __TEXT = plain VAs)."""
import struct
import sys
sys.path.insert(0, "scripts")
from macho_setup import MachO

m = MachO(r"analysis\rootfs_extract\Applications\Setup.app\Setup")
mn_a, mn_s, mn_f = m.sect("__TEXT", "__objc_methname")
raw = m.raw
targets = ["ensureActivationWithCompletionHandler:",
           "activationLockInfoFromDeviceWithCompletion:",
           "setICloudAppleIdFromActivation:",
           "setRequireiCloudAnalyticsOptIn:"]
vas = {}
for t in targets:
    b = t.encode() + b"\x00"
    i = mn_f
    while True:
        i = raw.find(b, i)
        if i < 0:
            break
        vas[t] = m.off2va(i)
        i += 1

a, s, f = m.sect("__TEXT", "__objc_methlist")
# absolute pointer scan across whole __TEXT (method lists point to methname directly)
text_a, text_s, text_f = m.sect("__TEXT", "__text")
for name, nva in vas.items():
    hits = []
    for off in range(text_f, text_f + text_s - 8, 8):
        v = struct.unpack_from("<Q", raw, off)[0]
        if v == nva:
            hits.append(hex(m.off2va(off)))
    print(name, hex(nva), "-> refs in __text:", hits)
