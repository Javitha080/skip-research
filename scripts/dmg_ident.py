import binascii

# Identify 141-08824-252.dmg (16MB, Cryptex1 AppOS) and check tails of dmgs
base = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'
for name in ['141-08824-252.dmg', '141-09491-250.dmg', '141-10399-248.dmg']:
    with open(base + '\\' + name, 'rb') as f:
        head = f.read(32)
        f.seek(-512, 2)
        tail = f.read()
    print(name)
    print('  head:', binascii.hexlify(head).decode())
    print('  head ascii:', ''.join(chr(c) if 32 <= c < 127 else '.' for c in head))
    koly = tail.find(b'koly')
    print('  koly trailer found at tail offset:', koly)
    if koly >= 0:
        print('  trailer ascii:', ''.join(chr(c) if 32 <= c < 127 else '.' for c in tail[koly:koly+128]))
    # search for known magics in first 4KB
    f = open(base + '\\' + name, 'rb')
    chunk = f.read(4096)
    for mag in [b'UDSP', b'koly', b'ASIF', b'IM4P', b'bzip', b'zlib', b'\x78\x9c', b'\x1f\x8b', b'ILfA', b'crs ]']:
        i = chunk.find(mag)
        if i >= 0:
            print('  found', mag, 'at', i)
