import plistlib

p = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore\BuildManifest.plist'
d = plistlib.load(open(p, 'rb'))
bi = d['BuildIdentities'][0]['Manifest']
for name, entry in sorted(bi.items()):
    info = entry.get('Info', {})
    path = info.get('Path', '')
    pers = info.get('Personalize', '')
    dig = entry.get('Digest')
    dgh = dig.hex()[:16] if dig else '-'
    print('%-34s path=%-46s pers=%-5s dig=%s' % (name, path, pers, dgh))
