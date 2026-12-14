import os

# Probe ramdisk payload format + scan mtree for activation-related paths
outdir = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch\analysis'

# --- ramdisk format detection ---
for name in ['restore_ramdisk.bin', 'update_ramdisk.bin']:
    p = os.path.join(outdir, name)
    with open(p, 'rb') as f:
        head = f.read(64)
        size = os.path.getsize(p)
        f.seek(max(0, size - 1024))
        tail = f.read()
    print('==', name, 'size', size)
    print('  head32:', head[:32].hex())
    print('  NXSB@32:', head[32:36])
    for mag in [b'koly', b'NXSB', b'ASIF', b'ILfA', b'udif', b'bzip', b'\x78\x9c', b'\x1f\x8b']:
        print('  tail contains %r: %s' % (mag, mag in tail))
    # scan first 4MB for magics
    with open(p, 'rb') as f:
        chunk = f.read(4 * 1024 * 1024)
    for mag in [b'NXSB', b'koly', b'ASIF']:
        i = chunk.find(mag)
        print('  first4MB find %r: %d' % (mag, i))

# --- mtree: check compression magic, then string-scan ---
mp = os.path.join(outdir, 'rootfs_mtree.bin')
with open(mp, 'rb') as f:
    head = f.read(16)
print('== mtree head:', head[:16].hex(), head[:8])

terms = [
    b'Setup.app', b'mobileactivation', b'MobileActivation', b'lockdownd',
    b'CommCenter', b'ActivationLock', b'albert', b'MobileGestalt',
    b'liblockdown', b'CheckIn', b'Sharing', b'WiFiManager',
]
counts = {t: 0 for t in terms}
samples = {t: [] for t in terms}
CHUNK = 8 * 1024 * 1024
overlap = 64
with open(mp, 'rb') as f:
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
                if len(samples[t]) < 3:
                    s = max(0, i - 50)
                    samples[t].append(data[s:i + len(t) + 50])
                start = i + 1
        prev = data[-overlap:]
for t in terms:
    print('%-20s %d' % (t.decode(), counts[t]))
    for s in samples[t]:
        print('    ', ''.join(chr(c) if 32 <= c < 127 else '.' for c in s))
