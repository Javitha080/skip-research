import base64
import plistlib
import re

bm = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore\BuildManifest.plist'
raw = open(bm, 'rb').read()
d = plistlib.loads(raw)

bi = d['BuildIdentities'][0]
print('top-level keys of identity 0:', sorted(bi.keys()))
for k, v in bi.items():
    if k in ('Manifest', 'Info'):
        continue
    print('  %s = %r' % (k, v))

print()
print('Info keys:', sorted(bi['Info'].keys()))
for k in ['RestoreRequestRules', 'RestoreBehavior', 'DeviceClass', 'BoardConfig',
          'Variant', 'FDRSupport', 'RestoreAttestationMode', 'ApBoardID']:
    if k in bi['Info']:
        print('  Info.%s = %r' % (k, bi['Info'][k]))

# Find RestoreRequestRules anywhere in the plist structure
def walk(obj, path=''):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if 'Rule' in str(k) or 'Condition' in str(k) or 'Action' in str(k):
                print('FOUND %s.%s = %r' % (path, k, v))
            walk(v, path + '.' + str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            walk(v, path + '[%d]' % i)

print()
print('=== walking for rules/conditions ===')
walk(d)

# Raw context around RestoreRequestRules
print()
for m in re.finditer(rb'RestoreRequestRules', raw):
    s = max(0, m.start()-100)
    print('ctx:', raw[s:m.end()+400])
    break
