import os
import re

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
A = os.path.join(WD, 'analysis')

# The TSS request body is built as a plist/xml. Look for the literal request
# field names used against gs.apple.com (they are C string constants).
data = open(os.path.join(A, 'update_ramdisk.bin'), 'rb').read()

TERMS = [
    b'APTicket', b'BBTicket', b'BasebandTicket', b'Shsh', b'SHSH',
    b'@AppleLogo', b'@KernelCache', b'@iBSS', b'@iBEC', b'@iBoot',
    b'@RestoreRamDisk', b'@SEP', b'@TrustCache', b'@SystemVolume',
    b'@DeviceTree', b'@RecoveryMode', b'@BatteryCharging',
    b'@ProgGeo', b'@UpdateLogo', b'@RestoreDeviceTree',
    b'Ap,ECID', b'Ap,Nonce', b'Ap,OnlyOneCDigest', b'Ap,ProductionMode',
    b'Ap,SecurityMode', b'Ap,Target', b'Ap,Volume',
    b'ApBoardID', b'ApChipID', b'ApSecurityDomain',
    b'PearlCertificationRootPub', b'BayouCertificationRootPub',
    b'AppleCertificationRootCA', b'BasebandCert',
    b'Digest', b'Personalization', b'EPRO', b'ESEC', b'DSEC',
    b'request', b'Request', b'@nounce', b'nonce',
    b'com.apple.mobilesoftwareupdate', b'AMAuthInstall',
    b'Install', b'Upgrade', b'Erase', b'Restore',
    b'URL', b'url', b'POST', b'Content-Type', b'application/xml',
    b'plist', b'<dict>', b'<key>',
]
for t in TERMS:
    c = data.count(t)
    if c:
        print('%-40s %d' % (t.decode('latin1'), c))

print('\n=== raw context for key TSS fields ===')
for t in [b'APTicket', b'BBTicket', b'Ap,ECID', b'Ap,Nonce', b'@KernelCache',
          b'PearlCertificationRootPub', b'AMAuthInstallSetSigningServerURL',
          b'AMAuthInstallSsoInitialize', b'gs.apple.com']:
    s = 0
    shown = 0
    while shown < 3:
        i = data.find(t, s)
        if i < 0:
            break
        seg = data[max(0, i - 150):i + len(t) + 150]
        txt = ''.join(chr(c) if 32 <= c < 127 else '.' for c in seg)
        print('\n[%s @%d]' % (t.decode('latin1'), i))
        print('   ', txt)
        s = i + 1
        shown += 1
