"""Cross-reference device lockdown key-related fields against the BuildManifest."""
import json
import os
import plistlib

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
IPSW = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'

dev = json.load(open(os.path.join(WD, 'analysis', 'device_lockdown.json')))
bm = plistlib.load(open(os.path.join(IPSW, 'BuildManifest.plist'), 'rb'))

print('device CertID            = %d (0x%08X)' % (dev['CertID'], dev['CertID']))
print('device BasebandCertId    = %d (0x%08X)' % (dev['BasebandCertId'], dev['BasebandCertId']))
print('device BasebandMasterKeyHash = %s' % dev['BasebandMasterKeyHash'])
print('device ChipID=%d (0x%X)  BoardId=%d  DieID=%d  UniqueChipID=%d' % (
    dev['ChipID'], dev['ChipID'], dev['BoardId'], dev['DieID'], dev['UniqueChipID']))
print('device BasebandChipID    = %d (0x%X)' % (dev['BasebandChipID'], dev['BasebandChipID']))
print('device FusingStatus=%s ProductionSOC=%s PkHash=%s' % (
    dev['FusingStatus'], dev['ProductionSOC'], dev['PkHash']['$hex']))
print('device UniqueDeviceID    = %s' % dev['UniqueDeviceID'])

pk = bytes.fromhex(dev['PkHash']['$hex'])
print('\nP[0:4] of PkHash = %s == CertID 0x%08X ? %s' % (
    pk[:4].hex().upper(), dev['CertID'], pk[:4].hex().upper() == '%08X' % dev['CertID']))

bi = bm['BuildIdentities'][0]
bbh = bi['BbActivationManifestKeyHash'].hex().upper()
print('\nBuildManifest BbActivationManifestKeyHash = %s' % bbh)
print('== device BasebandMasterKeyHash            ? %s' % (bbh == dev['BasebandMasterKeyHash']))
def hx(v):
    return int(v, 0) if isinstance(v, str) else v

print('BbChipID=0x%X (%d) == device BasebandChipID ? %s' % (
    hx(bi['BbChipID']), hx(bi['BbChipID']), hx(bi['BbChipID']) == dev['BasebandChipID']))
print('ApChipID=0x%X (%d) == device ChipID        ? %s' % (
    hx(bi['ApChipID']), hx(bi['ApChipID']), hx(bi['ApChipID']) == dev['ChipID']))
print('ApBoardID=0x%X (%d) == device BoardId       ? %s' % (
    hx(bi['ApBoardID']), hx(bi['ApBoardID']), hx(bi['ApBoardID']) == dev['BoardId']))

# does the PkHash (48 B) appear anywhere in the BuildManifest bytes?
raw = open(os.path.join(IPSW, 'BuildManifest.plist'), 'rb').read()
print('\nP[0:8] of PkHash present in BuildManifest bytes? %s' % (pk[:8] in raw))
print('full PkHash present in BuildManifest bytes?      %s' % (pk in raw))
print('full PkHash present in any IPSW *.im4p/plist? (searched below)')

# search every BuildIdentities scalar blob for a match with PkHash
def walk(o, path=''):
    if isinstance(o, bytes):
        if o == pk or o[:4] == pk[:4] and len(o) == 48:
            print('  candidate at %s len=%d %s' % (path, len(o), o.hex()[:32]))
    elif isinstance(o, dict):
        for k, v in o.items():
            walk(v, path + '/' + str(k))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            walk(v, path + '/%d' % i)

walk(bm)
print('done')
