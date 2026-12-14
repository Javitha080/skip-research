import os
import sys

import lzfse
from pyimg4 import IM4P

base = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'
outdir = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis'
os.makedirs(outdir, exist_ok=True)

targets = {
    'kernelcache.release.iphone13': 'kernelcache_release',
    'kernelcache.research.iphone13': 'kernelcache_research',
    'Firmware\\all_flash\\iBoot.d53g.RELEASE.im4p': 'iboot',
    'Firmware\\dfu\\iBEC.d53g.RELEASE.im4p': 'ibec',
    'Firmware\\all_flash\\LLB.d53g.RELEASE.im4p': 'llb',
    'Firmware\\dfu\\iBSS.d53g.RELEASE.im4p': 'ibss',
}

for rel, name in targets.items():
    path = os.path.join(base, rel)
    if not os.path.exists(path):
        print('MISSING', rel)
        continue
    im4p = IM4P(open(path, 'rb').read())
    pl = im4p.payload
    data = pl.data
    print('%-18s comp=%s raw=%d' % (name, pl.compression, len(data)))
    if data[:4] == b'bvx1' or data[:4] == b'bvx2' or data[:4] == b'bvx$' or b'bvx$' in data[:64]:
        out = lzfse.decompress(data)
    else:
        out = data
    op = os.path.join(outdir, name + '.bin')
    open(op, 'wb').write(out)
    print('   -> %s (%d) head=%r' % (op, len(out), out[:8]))
