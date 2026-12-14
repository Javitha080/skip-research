"""Search whole __DATA/__TEXT for relative/absolute refs to the 4 selectors;
also check if BuddyEnrollmentCoordinator is in __objc_classname."""
import struct
import sys
sys.path.insert(0, "scripts")
from macho_setup import MachO

m = MachO(r"analysis\rootfs_extract\Applications\Setup.app\Setup")
raw = m.raw

# class names
names = m.class_names()
print("classname count:", len(names))
for probe in ("BuddyEnrollmentCoordinator", "_TtC5Setup25BuddyEnrollmentCoordinator",
              "BuddyActivationState", "BuddySkipWiFiAlertController",
              "BuddyPostActivationAppStateController"):
    hits = [n for n in names if probe in n]
    print("probe %-50s -> %s" % (probe, hits[:4]))

mn_a, mn_s, mn_f = m.sect("__TEXT", "__objc_methname")
targets = {}
for t in ["ensureActivationWithCompletionHandler:",
          "activationLockInfoFromDeviceWithCompletion:",
          "setICloudAppleIdFromActivation:",
          "setRequireiCloudAnalyticsOptIn:"]:
    b = t.encode() + b"\x00"
    i = raw.find(b, mn_f)
    targets[t] = m.off2va(i)

# scan __DATA and __DATA_CONST for int32 rel refs
for seg in ("__DATA", "__DATA_CONST"):
    for sg, sn, a, s, f in m.sects:
        if sg != seg:
            continue
        for name, nva in targets.items():
            for o in range(f, f + s - 4, 4):
                d = struct.unpack_from("<i", raw, o)[0]
                if m.off2va(o) + d == nva:
                    print("REL ref %s: %s,%s @ %s -> %s" % (name, sg, sn, hex(m.off2va(o)), seg))
        # absolute qword
        for name, nva in targets.items():
            for o in range(f, f + s - 8, 8):
                if struct.unpack_from("<Q", raw, o)[0] == nva:
                    print("ABS ref %s: %s,%s @ %s" % (name, sg, sn, hex(m.off2va(o))))
