"""Digest algorithm check for the SSV root_hash / trustcache BuildManifest components."""
import hashlib
import os
import plistlib

base = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'
d = plistlib.load(open(os.path.join(base, 'BuildManifest.plist'), 'rb'))
man = d['BuildIdentities'][0]['Manifest']
for k in ('SystemVolume', 'StaticTrustCache', 'Cryptex1,AppVolume',
          'Cryptex1,AppTrustCache', 'RestoreTrustCache', 'OS', 'KernelCache'):
    v = man.get(k)
    if not v:
        print(k, 'absent')
        continue
    dig = v.get('Digest')
    info = v.get('Info', {})
    p = info.get('Path')
    print('%-26s digestlen=%s personalize=%s path=%s' % (
        k, None if dig is None else len(dig), info.get('Personalize'), p))
    if p and dig:
        fp = os.path.join(base, p.replace('/', os.sep))
        if not os.path.exists(fp):
            print('   file missing:', fp)
            continue
        data = open(fp, 'rb').read()
        hit = None
        for name, fn in (('SHA-256', hashlib.sha256), ('SHA-384', hashlib.sha384),
                         ('SHA-512', hashlib.sha512), ('SHA-1', hashlib.sha1)):
            h = fn(data).digest()
            if h == dig or h[:len(dig)] == dig:
                hit = name
                break
        print('   -> %s' % (hit or 'no match'))
