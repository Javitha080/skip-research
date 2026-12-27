import sys, pathlib, hashlib, re
sys.path.insert(0, r'OffsetFinder2-main\OffsetFinder2-main')
import terminus_profile as tp

blob = pathlib.Path(r'lab\pulled\kernelcache.24B156.bin').read_bytes()
print('size', len(blob), 'sha256', hashlib.sha256(blob).hexdigest())
imgs = tp.images(blob)
print('fileset images', len(imgs))
for n in sorted(imgs):
    if n == 'com.apple.kernel' or 'ANEInterface' in n or 'IOMobileGraphics' in n:
        im = imgs[n]
        segs = [(s.name, hex(s.vmaddr), hex(s.vmsize), hex(s.fileoff), hex(s.filesize))
                for s in im.segments if s.name in ('__TEXT', '__TEXT_EXEC', '__DATA', '__LINKINFO')]
        print(' ', n, 'vm', hex(im.vmaddr), 'foff', hex(im.fileoff), segs)
m = re.search(rb'Darwin Kernel Version [ -~]{0,130}', blob)
print('VERSION', m.group(0).decode('latin1') if m else None)
print('iphone13 strs', sorted(set(x.group(0).decode() for x in re.finditer(rb'iPhone13,[0-9]', blob)))[:10])
print('build strs', sorted(set(x.group(0).decode() for x in re.finditer(rb'24B[0-9]{2,3}', blob)))[:10])
