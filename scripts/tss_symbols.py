import os
import re

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
A = os.path.join(WD, 'analysis')

# AMAuthInstall = Apple Mobile Auth Install -> the TSS client used during restore.
# Pull every AMAuthInstall* / TSS* / *Ticket* symbol and the request-building strings.
for name in ['update_ramdisk', 'restore_ramdisk']:
    path = os.path.join(A, name + '.bin')
    data = open(path, 'rb').read()
    print('\n' + '=' * 72)
    print(name, len(data))
    print('=' * 72)

    pats = {
        'AMAuthInstall': rb'AMAuthInstall[A-Za-z0-9_]{0,60}',
        'TSS': rb'\bTSS[A-Za-z0-9_]{2,50}',
        'Ticket': rb'[A-Za-z0-9_]*Ticket[A-Za-z0-9_]*',
        'Img4': rb'[A-Za-z0-9_]*[Ii]mg4[A-Za-z0-9_]*',
        'Signing': rb'[A-Za-z0-9_]*Signing[A-Za-z0-9_]*',
        'Manifest': rb'[A-Za-z0-9_]*Manifest[A-Za-z0-9_]*',
        'Personaliz': rb'[A-Za-z0-9_]*Personaliz[A-Za-z0-9_]*',
        'Nonce': rb'[A-Za-z0-9_]*[Nn]once[A-Za-z0-9_]*',
        'ECID': rb'[A-Za-z0-9_]*ECID[A-Za-z0-9_]*',
        'Query': rb'[A-Za-z0-9_]*Query[A-Za-z0-9_]*',
        'Server': rb'[A-Za-z0-9_]*Server[A-Za-z0-9_]*',
        'Digest': rb'[A-Za-z0-9_]*Digest[A-Za-z0-9_]*',
        'BbTicket': rb'[A-Za-z0-9_]*Bb[A-Za-z0-9_]*',
        'FDR': rb'\bFDR[A-Za-z0-9_]{0,40}',
        'Provision': rb'[A-Za-z0-9_]*Provision[A-Za-z0-9_]*',
    }
    for label, pat in pats.items():
        found = sorted(set(m.group().decode('latin1') for m in re.finditer(pat, data)))
        if found:
            print('\n-- %s (%d) --' % (label, len(found)))
            for f in found[:70]:
                print('   ', f)
    del data
