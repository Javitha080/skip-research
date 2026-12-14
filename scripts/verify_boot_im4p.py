"""Extract real iBoot/iBSS/iBEC/LLB payloads from the IPSW im4p files with
pyimg4, hash-compare against analysis/*.bin, and search for fm-activation-locked."""
import hashlib
import os

from pyimg4 import IM4P

IPSW = r"C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore\Firmware"
TARGETS = [
    ("iBoot", os.path.join(IPSW, "all_flash", "iBoot.d53g.RELEASE.im4p"),
     r"analysis\iboot.bin"),
    ("LLB", os.path.join(IPSW, "all_flash", "LLB.d53g.RELEASE.im4p"),
     r"analysis\llb.bin"),
    ("iBSS", os.path.join(IPSW, "dfu", "iBSS.d53g.RELEASE.im4p"),
     r"analysis\ibss.bin"),
    ("iBEC", os.path.join(IPSW, "dfu", "iBEC.d53g.RELEASE.im4p"),
     r"analysis\ibec.bin"),
]

for label, im4p_path, existing in TARGETS:
    raw = open(im4p_path, "rb").read()
    img4 = IM4P(raw)
    try:
        pl = img4.payload
        try:
            pl.decompress()
        except Exception:
            pass
        pdata = pl.data
    except Exception as e:
        print("%s: extraction failed: %r" % (label, e))
        continue
    h_new = hashlib.sha256(pdata).hexdigest()
    h_old = hashlib.sha256(open(existing, "rb").read()).hexdigest()
    print("%-6s payload=%d bytes sha256=%s" % (label, len(pdata), h_new))
    print("       analysis file %s sha256=%s match=%s"
          % (existing, h_old, h_new == h_old))
    print("       fm-activation-locked in payload:",
          b"fm-activation-locked" in pdata)
    for needle in (b"activationlocked", b"ActivationLock",
                   b"fm-spkeys", b"ownership-warning"):
        print("       %s: %s" % (needle.decode(), needle in pdata))
