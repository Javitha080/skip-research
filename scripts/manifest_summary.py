import plistlib
import re

bm = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore\BuildManifest.plist'
raw = open(bm, 'rb').read()
d = plistlib.loads(raw)

print('=== top-level keys ===')
print(sorted(d.keys()))
for k in ['ApBoardID','ApChipID','ApSecurityDomain','UniqueBuildID','BuildIdentities']:
    if k in d and k != 'BuildIdentities':
        print('  %s = %r' % (k, d[k]))
print('  num BuildIdentities =', len(d['BuildIdentities']))

print()
print('=== per-identity summary ===')
for i, bi in enumerate(d['BuildIdentities']):
    info = bi.get('Info', {})
    man = bi.get('Manifest', {})
    print('identity %d: Variant=%r RestoreBehavior=%r DeviceClass=%r Board=%r' % (
        i, info.get('Variant'), info.get('RestoreBehavior'),
        info.get('DeviceClass'), info.get('BoardConfig')))
    print('    components=%d  keys=%s' % (len(man), sorted(set(k.split(',')[0] for k in man))))

print()
print('=== fields mentioning Activation / FDR / Attestation ===')
for term in [b'BbActivationManifestKeyHash', b'BbProvisioningManifestKeyHash',
             b'BbFDRSecurityKeyHash', b'FDRSupport', b'RestoreAttestationMode',
             b'RequestManifestProperties', b'Ap,VM', b'Ap,Timestamp']:
    print('%s -> %d occurrences' % (term.decode(), raw.count(term)))

# print context for Activation occurrences
print()
for m in re.finditer(rb'Activation', raw):
    s = max(0, m.start()-160)
    ctx = raw[s:m.end()+80]
    txt = ctx.decode('latin1', 'replace')
    txt = re.sub(r'[\t\n]+', ' ', txt)
    print('  ...', txt[-230:])
    print()

# RequestManifestProperties values
print('=== RequestManifestProperties ===')
for i, bi in enumerate(d['BuildIdentities']):
    rmp = bi.get('RequestManifestProperties')
    if rmp:
        print('identity %d: %r' % (i, rmp))
