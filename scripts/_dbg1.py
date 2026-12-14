"""Debug: function starts blob + classlist failures."""
import sys
sys.path.insert(0, "scripts")
from macho_setup import MachO

m = MachO(r"analysis\rootfs_extract\Applications\Setup.app\Setup")
print("func_starts off=%#x size=%#x" % (m.func_starts_off, m.func_starts_sz))
blob = m.raw[m.func_starts_off:m.func_starts_off + 64]
print("first bytes:", " ".join("%02x" % b for b in blob))
print("func count:", len(m.funcs), "first:", [hex(x) for x in m.funcs[:10]])

# classlist failures
fails = []
for rawv, dec in m.classlist():
    if isinstance(dec, tuple) or dec == 0:
        fails.append(("decode", hex(rawv), dec))
        continue
    info = m.class_ro(dec)
    if not info or not info["name"]:
        fails.append(("ro", hex(dec), info))
print("failures:", len(fails))
for f in fails[:15]:
    print("   ", f)

# try alternative: name pointer at ro+24 might need decode differently
# dump raw bytes of a failing class object
for rawv, dec in m.classlist():
    if isinstance(dec, tuple):
        continue
    info = m.class_ro(dec)
    if not info or not info["name"]:
        co = m.va2off(dec)
        print("class at %#x bytes:" % dec, " ".join("%016x" % m.fix(co + i * 8) for i in range(6)))
        # decode each field
        for i in range(6):
            v = m.fix(co + i * 8)
            print("    +%d: %#x -> %s" % (i * 8, v, m.decode(v)))
        break
