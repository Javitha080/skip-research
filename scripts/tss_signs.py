import binascii
import plistlib

bm = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore\BuildManifest.plist'
raw = open(bm, 'rb').read()
d = plistlib.loads(raw)

bi = d['BuildIdentities'][0]
man = bi['Manifest']

print('=' * 72)
print('WHAT TSS SIGNS — per-component Digest / Personalize / Trusted')
print('=' * 72)
print('%-34s %-8s %-10s %s' % ('Component', 'Digest', 'Personalize', 'Trusted/Notes'))
print('-' * 100)
n_dig = n_pers = 0
for k in sorted(man):
    v = man[k]
    if not isinstance(v, dict):
        continue
    dig = 'Y' if 'Digest' in v else '-'
    if 'Digest' in v:
        n_dig += 1
    per = 'Y' if v.get('Personalize') else '-'
    if v.get('Personalize'):
        n_pers += 1
    notes = []
    for extra in ['Trusted', 'Info', 'FDROptions', 'UniqueBuildID', 'EPRO', 'ESEC']:
        if extra in v:
            notes.append('%s=%r' % (extra, v[extra]))
    print('%-34s %-8s %-10s %s' % (k, dig, per, ' '.join(notes)[:44]))
print('-' * 100)
print('components with Digest: %d   Personalize=true: %d   total: %d' % (n_dig, n_pers, len(man)))

# Ap,* properties TSS is asked to bind
print()
print('=' * 72)
print('PER-COMPONENT Info / TSS-binding fields (identity 0, sample)')
print('=' * 72)
shown = 0
for k in sorted(man):
    v = man[k]
    if isinstance(v, dict) and 'Info' in v and shown < 12:
        print('\n%s:' % k)
        print('   Info=%r' % (v['Info'],))
        for kk in v:
            if kk not in ('Digest', 'Info'):
                print('   %s=%r' % (kk, v[kk]))
        shown += 1

# BuildIdentity-level TSS request fields
print()
print('=' * 72)
print('IDENTITY-LEVEL FIELDS (TSS request header)')
print('=' * 72)
for k in sorted(bi):
    if k == 'Manifest':
        continue
    print('  %s = %r' % (k, bi[k]))
