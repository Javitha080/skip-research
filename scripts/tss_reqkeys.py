import os
import re

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
A = os.path.join(WD, 'analysis')

# The TSS request plist keys. In libauthinstall they are literal strings like
# "@ApImg4Ticket", "ApImg4Ticket", "Ap,ECID", "@BoardTicket", "BbTicket" ...
# Search the update ramdisk AND the host-side strings.
data = open(os.path.join(A, 'update_ramdisk.bin'), 'rb').read()

KEYS = [
    '@ApImg4Ticket', 'ApImg4Ticket', '@ApTicket', 'ApTicket',
    '@BoardTicket', 'BoardTicket', 'BbTicket', 'BasebandTicket',
    '@BasebandFirmware', 'BasebandFirmware', 'BasebandManifest',
    '@KernelCache', 'KernelCache', '@iBSS', '@iBEC', '@iBoot',
    '@RestoreRamDisk', 'RestoreRamDisk', '@DeviceTree', 'DeviceTree',
    '@RestoreLogo', 'RecoveryMode', 'AppleLogo', 'BatteryCharging0',
    '@TrustCache', 'TrustCache', 'StaticTrustCache',
    'Ap,ECID', 'Ap,Nonce', 'Ap,OnlyOneCDigest', 'Ap,ProductionMode',
    'Ap,SecurityMode', 'Ap,Target', 'Ap,Volume', 'Ap,OSLongVersion',
    'Ap,ProductMarketingVersion', 'Ap,CurrentBuildVersion',
    'ApBoardID', 'ApChipID', 'ApSecurityDomain', 'Ap,UID',
    'PearlCertificationRootPub', 'BayouCertificationRootPub',
    'AppleCertificationRootPub', 'BasebandCert', 'BasebandNonce',
    'FDRSupport', 'FDRSealingMap', 'FDRAllowUnsealed',
    'SavageCert', 'SavageNonce', 'YonkersCert',
    'ProvisioningManifest', 'ActivationManifest',
    'RequestManifestProperties', 'RestoreAttestationMode',
    'UniqueBuildID', 'BuildVersion', 'SupportedProductTypes',
    'EPRO', 'ESEC', 'DSEC', 'DPRO',
    'Digest', 'Trusted', 'Personalize',
]
print('=== TSS request key presence in update_ramdisk ===')
for k in KEYS:
    b = k.encode()
    c = data.count(b)
    if c:
        print('  %-38s %d' % (k, c))

# Also search for the '<key>' XML fragments that would be a TSS request body
print('\n=== XML <key> fragments (first 60 distinct) ===')
xml_keys = sorted(set(m.group(1).decode('latin1')
                      for m in re.finditer(rb'<key>([^<]{2,60})</key>', data)))
print('distinct xml keys:', len(xml_keys))
for k in xml_keys[:60]:
    print('   ', k)

# The device-side activation protocol: search for XPC method names around mobileactivation
print('\n=== mobileactivation / activation XPC + plist names ===')
for pat in [rb'com\.apple\.mobileactivation[A-Za-z0-9_\.]{0,50}',
            rb'[A-Za-z0-9_]*[Aa]ctivation[A-Za-z0-9_]{0,40}',
            rb'MobileActivation[A-Za-z0-9_]{0,40}']:
    found = sorted(set(m.group().decode('latin1') for m in re.finditer(pat, data)))
    if found:
        print('\n-- %s (%d) --' % (pat[:30], len(found)))
        for f in found[:50]:
            print('   ', f)
