"""Map 1+2: baseband-activation and Activation-Lock string surfaces.

Scans mobileactivationd, iBoot, iBEC, LLB, kernelcache and Setup.app for the
strings that define the two maps, and dumps them grouped by subsystem.

Usage: python map_baseband_lock.py
"""
import os
import re

PRINT = re.compile(rb"[\x20-\x7e]{5,}")

TARGETS = [
    ("mobileactivationd", r"analysis\rootfs_extract\usr\libexec\mobileactivationd"),
    ("Setup.app", r"analysis\rootfs_extract\Applications\Setup.app\Setup"),
    ("lockdownd", r"analysis\rootfs_extract\usr\libexec\lockdownd"),
]

GROUPS = {
    "BASEBAND": re.compile(
        rb"baseband|BbAct|bbfw|Mav\d|CommCenter|SKey|AKey|BasebandTicket|"
        rb"BBInfo|ProvisioningManifest|FDRSecurity|BbChip|BbSNUM|"
        rb"deviceservices/baseband|updateBasebandTicket|deliver_baseband|"
        rb"copy_baseband|create_baseband|BasebandRequest|BasebandOverride|"
        rb"WaitForBaseband|BasebandWait", re.I),
    "ACTIVATION_LOCK": re.compile(
        rb"activation.?lock|ActivationLock|fm-activation-locked|FindMy|Find My|"
        rb"LostMode|lost.?mode|OwnerAppleID|PET\b|altDSID|Escrow|"
        rb"GetActivationLockState|ActivationLockToken|LockdownActivationRecord|"
        rb"protected.?by|eraseOnLock|ActivationLockIntended", re.I),
    "ALBERT_HTTP": re.compile(
        rb"albert\.apple|tbsc\.apple|humb\.apple|static\.ips|init\.itunes|"
        rb"raptor-dr|deviceservices/|X-Apple-", re.I),
}


def scan(label, path):
    if not os.path.exists(path):
        print("MISSING", path)
        return
    data = open(path, "rb").read()
    print("\n" + "=" * 78)
    print("%s  (%d bytes)" % (label, len(data)))
    hits = {k: [] for k in GROUPS}
    seen = set()
    for m in PRINT.finditer(data):
        s = m.group()
        if s in seen:
            continue
        for gname, rx in GROUPS.items():
            if rx.search(s):
                seen.add(s)
                hits[gname].append(s.decode("latin1"))
                break
    for gname in GROUPS:
        lst = sorted(set(hits[gname]))
        print("\n-- %s (%d) --" % (gname, len(lst)))
        for s in lst:
            print("   ", s[:200])


def scan_kernel(path, label):
    if not os.path.exists(path):
        print("MISSING", path)
        return
    data = open(path, "rb").read()
    print("\n" + "=" * 78)
    print("%s (%d bytes)" % (label, len(data)))
    for gname in ("ACTIVATION_LOCK", "BASEBAND"):
        rx = GROUPS[gname]
        found = sorted({m.group().decode("latin1")
                        for m in PRINT.finditer(data) if rx.search(m.group())})
        print("\n-- %s (%d) --" % (gname, len(found)))
        for s in found[:80]:
            print("   ", s[:200])


def main():
    for label, p in TARGETS:
        scan(label, p)

    # boot chain + kernel from decoded artifacts
    for label, p in [
        ("iBoot", r"analysis\iBoot"),
        ("iBEC", r"analysis\iBEC"),
        ("LLB", r"analysis\LLB"),
        ("kernelcache", r"analysis\kernelcache.release"),
    ]:
        if os.path.exists(p):
            scan_kernel(p, label)
        else:
            # look for it
            for root, dirs, files in os.walk(r"analysis"):
                for f in files:
                    if f.lower().startswith(label.lower()[:5]) and \
                            not f.endswith((".txt", ".md", ".plist")):
                        print("candidate:", os.path.join(root, f))


if __name__ == "__main__":
    main()
