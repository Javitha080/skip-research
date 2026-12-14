"""Extract embedded code-signing entitlements from Mach-O binaries.

Parses LC_CODE_SIGNATURE -> SuperBlob (0xfade0cc0) -> CodeDirectory/entitlements
slots (0xfade7171 embedded entitlements, 0xfade7172 requirements).

Usage: python entitlements.py <macho> [<macho> ...]
"""
import plistlib
import struct
import sys

MAGIC_LE = {
    0xfeedfacf: ('<', 64),   # MH_MAGIC_64 (little endian)
    0xcffaedfe: ('>', 64),   # MH_CIGAM_64 (big endian, rare)
    0xfeedface: ('<', 32),
    0xcefaedfe: ('>', 32),
}

LC_CODE_SIGNATURE = 0x1d
BLOB_EMB_ENTITLEMENTS = 0xfade7171
BLOB_EMB_ENTS_DER = 0xfade7172
BLOB_REQUIREMENTS = 0xfade0c01
SUPERBLOB = 0xfade0cc0


def u32(data, off, endian):
    return struct.unpack_from(endian + 'I', data, off)[0]


def find_code_signature(data):
    magic = struct.unpack_from('<I', data, 0)[0]
    if magic not in MAGIC_LE:
        magic = struct.unpack_from('>I', data, 0)[0]
    if magic not in MAGIC_LE:
        return None, None
    endian, bits = MAGIC_LE[magic]
    # header: magic,cputype,cpusubtype,filetype,ncmds,sizeofcmds,flags[,reserved]
    ncmds = u32(data, 16, endian)
    off = 32 if bits == 64 else 28
    for _ in range(ncmds):
        cmd = u32(data, off, endian)
        cmdsize = u32(data, off + 4, endian)
        if cmd == LC_CODE_SIGNATURE:
            dataoff = u32(data, off + 8, endian)
            datasize = u32(data, off + 12, endian)
            return dataoff, datasize
        off += cmdsize
    return None, None


def parse_superblob(data, base, size):
    # code-signature blob headers are BIG-endian (0xfade.... network order)
    magic = u32(data, base, '>')
    if magic != SUPERBLOB:
        return {}
    count = u32(data, base + 8, '>')
    out = {}
    for i in range(count):
        typ = u32(data, base + 12 + i * 8, '>')
        boff = u32(data, base + 16 + i * 8, '>')
        out[typ] = base + boff
    return out


def main():
    for path in sys.argv[1:]:
        print('=' * 76)
        print(path)
        try:
            data = open(path, 'rb').read()
        except OSError as e:
            print('  read error:', e)
            continue
        off, size = find_code_signature(data)
        if off is None:
            print('  no LC_CODE_SIGNATURE (maybe dyld-cache shared)')
            continue
        entries = parse_superblob(data, off, size)
        if not entries:
            print('  superblob not found at 0x%x' % off)
            continue
        got = False
        for typ, boff in entries.items():
            if typ in (BLOB_EMB_ENTITLEMENTS, BLOB_EMB_ENTS_DER, 0x5):
                blen = u32(data, boff + 4, '>')
                blob = data[boff + 8: boff + blen]
                try:
                    pl = plistlib.loads(blob)
                    print('  -- entitlements (blob 0x%x) --' % typ)
                    print(plistlib.dumps(pl, sort_keys=False).decode('utf-8', 'replace'))
                    got = True
                except Exception as e:
                    print('  entitlement blob parse error:', e)
                    print('   raw head:', blob[:120])
        if not got:
            print('  no entitlement blob; superblob types:', [hex(t) for t in entries])


if __name__ == '__main__':
    sys.exit(main())
