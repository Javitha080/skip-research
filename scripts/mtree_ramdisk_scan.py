import os
import re

outdir = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis'

# --- mtree pbze container: probe for compression frames ---
mp = os.path.join(outdir, 'rootfs_mtree.bin')
with open(mp, 'rb') as f:
    head = f.read(4096)
print('mtree head64:', head[:64].hex())
import zlib, bz2, lzma
for off in [0, 4, 8, 12, 16, 24, 32, 64, 128, 0x400]:
    for name, fn in [('zlib', lambda d: zlib.decompress(d)),
                     ('raw-deflate', lambda d: zlib.decompress(d, -15)),
                     ('bz2', lambda d: bz2.decompress(d)),
                     ('lzma', lambda d: lzma.decompress(d))]:
        try:
            out = fn(head[off:off + 4096])
            print('  OK %s at off %d -> %d bytes, head %r' % (name, off, len(out), out[:40]))
        except Exception:
            pass
# entropy check of whole file
with open(mp, 'rb') as f:
    data = f.read(1024 * 1024)
import collections
cnt = collections.Counter(data)
ent = -sum((c / len(data)) * __import__('math').log2(c / len(data)) for c in cnt.values())
print('first1MB entropy: %.2f' % ent)

# --- restore ramdisk: string scan for activation/TSS flow ---
rp = os.path.join(outdir, 'restore_ramdisk.bin')
terms = [b'albert.apple.com', b'mobileactivation', b'MobileActivation', b'BBTicket',
         b'BbTicket', b'BBActivation', b'APTicket', b'TSS', b'tss.apple.com',
         b'activation', b'Activation', b'FDR', b'shsh', b'SHSH', b'Personalize',
         b'Baseband', b'baseband', b'Setup.app', b'lockdown', b'pair']
counts = {t: 0 for t in terms}
samples = {t: [] for t in terms}
CHUNK = 8 * 1024 * 1024
overlap = 128
with open(rp, 'rb') as f:
    prev = b''
    while True:
        chunk = f.read(CHUNK)
        if not chunk:
            break
        data = prev + chunk
        for t in terms:
            start = 0
            while True:
                i = data.find(t, start)
                if i < 0:
                    break
                counts[t] += 1
                if len(samples[t]) < 2:
                    s = max(0, i - 60)
                    samples[t].append(data[s:i + len(t) + 60])
                start = i + 1
        prev = data[-overlap:]
print('== restore ramdisk hits ==')
for t in terms:
    if counts[t]:
        print('%-20s %d' % (t.decode('latin1'), counts[t]))
        for s in samples[t]:
            print('     ', ''.join(chr(c) if 32 <= c < 127 else '.' for c in s))
