import plistlib

# 1. Is 141-08824-252.dmg an APFS container?
p = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore\141-08824-252.dmg'
f = open(p, 'rb')
head = f.read(64)
print('141-08824 head32:', head[:32].hex())
print('magic@32:', head[32:36])
f.close()

# 2. TSS request rules / conditions inside build identities
bm = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore\BuildManifest.plist'
d = plistlib.load(open(bm, 'rb'))
for i, bi in enumerate(d['BuildIdentities']):
    for k in ['RestoreRequestRules', 'Conditions', 'Actions', 'RequestManifestProperties', 'RestoreAttestationMode', 'Trusted']:
        if k in bi:
            print('identity %d %s = %r' % (i, k, bi[k]))
    # also nested in Info?
    info = bi.get('Info', {})
    for k in ['RestoreRequestRules', 'Conditions', 'Actions']:
        if k in info:
            print('identity %d Info.%s = %r' % (i, k, info[k]))

# search raw for rule names
raw = open(bm, 'rb').read()
for term in [b'RestoreRequestRules', b'Ap,AMFI', b'Ap,SHA1', b'Ap,SHA384', b'Cryptex', b'Epoch', b'UID', b'NonceDomain']:
    print('%s: %d' % (term.decode(), raw.count(term)))

# 3. root_hash + trustcache file structure
import binascii
base = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore\Firmware'
for fn in ['141-10105-224.dmg.aea.root_hash', '141-10105-224.dmg.aea.trustcache']:
    b = open(base + '\\' + fn, 'rb').read(64)
    print(fn, '->', binascii.hexlify(b[:48]).decode(), repr(b[:16]))
