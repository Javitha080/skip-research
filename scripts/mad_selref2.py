"""Find selrefs in mobileactivationd with chained-fixup (rebase) decoding,
print exact selector strings for #40/#42 targets."""
import struct

import capstone

BIN = r"analysis\rootfs_extract\usr\libexec\mobileactivationd"
d = open(BIN, "rb").read()
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

segs = []
off = 32
_, _, _, _, ncmds, _, _, _ = struct.unpack_from("<IiiIIIII", d, 0)
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", d, off)
    if cmd == 0x19:
        segname = d[off + 8:off + 24].split(b"\x00")[0].decode()
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", d, off + 24)
        segs.append((segname, vmaddr, vmsize, fileoff, filesize))
    off += cmdsize


def file2vm(f):
    for name, vm, vs, fo, fs in segs:
        if fo <= f < fo + fs:
            return vm + (f - fo)
    return None


def vm2file(v):
    for name, vm, vs, fo, fs in segs:
        if vm <= v < vm + vs and (v - vm) < fs:
            fo2 = fo + (v - vm)
            return fo2
    return None


# 1. exact strings
for pref in (b"copyAttestationDictionary", b"createActivationInfo", b"issueUCRT"):
    st = 0
    print("### %r" % pref)
    while True:
        i = d.find(pref, st)
        if i < 0:
            break
        ctx = d[i:i + 70]
        end = ctx.find(b"\x00")
        print("  file %#x vm %s: %r" % (i, hex(file2vm(i)) if file2vm(i) else "?", ctx[:end if end > 0 else 70]))
        st = i + 1

# 2. selrefs with fixup decode
def find_selrefs(sv):
    out = []
    for name, vm, vs, fo, fs in segs:
        if not name.startswith("__DATA"):
            continue
        for p in range(fo, fo + fs - 8, 8):
            val = struct.unpack_from("<Q", d, p)[0]
            # rebase: bind bit (63) == 0, low 36 bits == sv low 36, high8 (bits36..43) == sv high byte
            if (val & (1 << 63)) == 0 and (val & 0xFFFFFFFFF) == (sv & 0xFFFFFFFFF) and ((val >> 36) & 0xFF) == ((sv >> 56) & 0xFF):
                out.append((vm + (p - fo), val))
    return out


for pref in (b"copyAttestationDictionaryWithCompletionBlock",):
    i = d.find(pref)
    sv = file2vm(i)
    print("\n### selref search for %r vm %#x" % (pref, sv))
    for srf, val in find_selrefs(sv):
        print("  selref @ vm %#x raw %#x" % (srf, val))

# 3. raw scan: any 8-byte in DATA whose low-36 match, print for manual review
i = d.find(b"copyAttestationDictionaryWithCompletionBlock")
sv = file2vm(i)
print("\n### loose scan (low36 match) for %#x" % sv)
for name, vm, vs, fo, fs in segs:
    if not name.startswith("__DATA"):
        continue
    for p in range(fo, fo + fs - 8, 8):
        val = struct.unpack_from("<Q", d, p)[0]
        if (val & 0xFFFFFFFFF) == (sv & 0xFFFFFFFFF):
            print("  %#x raw %#x bind=%d" % (vm + (p - fo), val, (val >> 63) & 1))
