"""Map 3+4: Setup.app UI flow and sandbox profiles.

Part A - UI: enumerates every Buddy* class/VC, storyboard/nib, and the
         activation-relevant panes from the Setup binary + its Info.plist.
Part B - sandbox: finds .sb / .sbpl profiles in the extracted rootfs and in
         the full listing, and reports container/ephemeral paths.

Usage: python map_ui_sandbox.py
"""
import os
import plistlib
import re

PRINT = re.compile(rb"[\x20-\x7e]{5,}")

SETUP = r"analysis\rootfs_extract\Applications\Setup.app\Setup"
INFO = r"analysis\rootfs_extract\Applications\Setup.app\Info.plist"
ROOT = r"analysis\rootfs_extract"
LISTING = r"analysis\rootfs_listing.txt"


def ui_map():
    print("=" * 78)
    print("A. UI MAP - Setup.app")
    print("=" * 78)

    # 1. class list
    data = open(SETUP, "rb").read()
    strings = [m.group().decode("latin1") for m in PRINT.finditer(data)]

    # ObjC class names
    objc = sorted({s for s in strings
                   if re.match(r"^_?OBJC_CLASS_\$_Buddy", s)})
    swift = sorted({s for s in strings
                    if s.startswith("_TtC5Setup") or s.startswith("_TtC33")})

    print("\n[A1] ObjC Buddy* classes (%d):" % len(objc))
    for s in objc:
        print("    ", s.replace("_OBJC_CLASS_$_", ""))

    print("\n[A2] Swift Setup types (%d):" % len(swift))
    for s in swift[:120]:
        print("    ", s)

    # 3. storyboards / nibs
    print("\n[A3] storyboards / nibs / xibs:")
    for s in sorted({s for s in strings
                     if re.search(r"\.storyboard|\.nib|\.xib|Main\.storyboard|"
                                  r"Buddy.*\.storyboard", s, re.I)}):
        print("    ", s)

    # 4. activation panes
    print("\n[A4] activation / lock / erase panes:")
    rx = re.compile(r"activ|activationlock|erase|lost.?mode|sign.?in|appleid|"
                    r"icloud|quickstart|proximity|enrollment|mdm|defer|"
                    r"softwareupdate|passcode|touch.?id|face.?id|siri|"
                    r"appearance|terms|diagnostic|location|analytics|"
                    r"screen.?time|apple.?pay|watch|cellular|wifi|language|"
                    r"region|keyboard|migration|restore", re.I)
    panes = sorted({s for s in strings
                    if re.match(r"^Buddy[A-Za-z]*(Controller|Pane|Step|View|"
                                r"Manager|Coordinator|Page|Task)$", s)
                    or re.match(r"^[A-Za-z]*Buddy[A-Za-z]*Controller$", s)})
    for s in panes:
        print("    ", s)

    # 5. view controller -> pane identifiers
    print("\n[A5] pane identifiers / restoration IDs:")
    for s in sorted({s for s in strings
                     if re.match(r"^[a-z]+(\.[a-z0-9]+){2,}$", s)
                     and re.search(r"buddy|setup|pane|flow", s, re.I)}):
        print("    ", s)

    # 6. Info.plist
    print("\n[A6] Setup.app Info.plist:")
    if os.path.exists(INFO):
        p = plistlib.load(open(INFO, "rb"))
        for k in sorted(p):
            v = p[k]
            if not isinstance(v, (dict, list)):
                print("    %-34s %s" % (k, str(v)[:140]))
        # principal class / storyboard
        for k in ("NSPrincipalClass", "UIMainStoryboardFile",
                  "NSMainNibFile", "CFBundleIdentifier", "UIBackgroundModes"):
            if k in p:
                print("    %-34s %s" % (k, p[k]))


def sandbox_map():
    print("\n" + "=" * 78)
    print("B. SANDBOX MAP")
    print("=" * 78)

    # .sb profiles on disk
    print("\n[B1] sandbox profile files in extracted rootfs:")
    n = 0
    for dp, dn, fn in os.walk(ROOT):
        for f in fn:
            if f.endswith((".sb", ".sbpl", ".sbprofile")) or \
                    "sandbox" in f.lower() and f.endswith((".plist", ".sb")):
                p = os.path.join(dp, f)
                print("    %s  (%d)" % (p.replace(ROOT, ""), os.path.getsize(p)))
                n += 1
    if not n:
        print("    (none extracted - sandbox profiles ship as code in the "
              "kernel / libsystem, see [B3])")

    # from full listing
    print("\n[B2] sandbox-related paths in full rootfs listing:")
    if os.path.exists(LISTING):
        rx = re.compile(r"sandbox|\.sb$|container|ephemeral|/"
                        r"(mobile|root)/Library/Containers", re.I)
        hits = []
        with open(LISTING, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if rx.search(line):
                    hits.append(line.rstrip())
        print("    %d matching lines" % len(hits))
        for h in hits[:60]:
            print("    ", h[:180])

    # entitlements: sandbox profile references
    print("\n[B3] sandbox-related entitlements seen in binaries:")
    ents = [
        (r"analysis\rootfs_extract\usr\libexec\mobileactivationd",
         "mobileactivationd"),
        (r"analysis\rootfs_extract\Applications\Setup.app\Setup", "Setup.app"),
        (r"analysis\rootfs_extract\usr\libexec\lockdownd", "lockdownd"),
    ]
    rx = re.compile(rb"com\.apple\.(sandbox|security|private|mobileappleaccount|"
                    rb"asecure|akd|account|backup|container|mach-o|"
                    rb"tempdir|system-group)[.\w]*")
    for p, label in ents:
        if not os.path.exists(p):
            continue
        data = open(p, "rb").read()
        found = sorted({m.group().decode() for m in rx.finditer(data)})
        print("    -- %s (%d) --" % (label, len(found)))
        for f in found:
            print("       ", f)


if __name__ == "__main__":
    ui_map()
    sandbox_map()
