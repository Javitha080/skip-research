import os
from pyimg4 import IM4P

base = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'
outdir = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis'
os.makedirs(outdir, exist_ok=True)

targets = {
    'Firmware\\141-10105-224.dmg.aea.mtree': 'rootfs_mtree',
    'kernelcache.release.iphone13': 'kernelcache_release',
    'kernelcache.research.iphone13': 'kernelcache_research',
    '141-10399-248.dmg': 'restore_ramdisk',
    '141-09491-250.dmg': 'update_ramdisk',
    'Firmware\\all_flash\\iBoot.d53g.RELEASE.im4p': 'iboot',
    'Firmware\\dfu\\iBEC.d53g.RELEASE.im4p': 'ibec',
    'Firmware\\all_flash\\LLB.d53g.RELEASE.im4p': 'llb',
    'Firmware\\all_flash\\sep-firmware.d53g.RELEASE.im4p': 'sep',
}

def magic(b):
    return b[:8]

for rel, name in targets.items():
    path = os.path.join(base, rel)
    if not os.path.exists(path):
        print('MISSING', rel)
        continue
    data = open(path, 'rb').read()
    try:
        im4p = IM4P(data)
        pl = im4p.payload
        print('%-18s fourcc=%s enc=%s comp=%s size=%s' % (
            name, im4p.fourcc, pl.encrypted, pl.compression, pl.size))
        if pl.encrypted:
            print('   keybags:', pl.keybags)
        try:
            raw = pl.decompress()
        except Exception as e:
            print('   decompress() failed:', e)
            raw = pl.data
        out = os.path.join(outdir, name + '.bin')
        with open(out, 'wb') as fh:
            fh.write(raw)
        print('   wrote %s (%d bytes) head=%r' % (out, len(raw), magic(raw)))
    except Exception as e:
        print(name, 'ERROR', type(e).__name__, e)
