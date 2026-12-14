"""Hash-usage map: compute, don't assert.

Part A: BuildManifest component Digest algorithm identification
Part B: root_hash / trustcache IM4P container facts
Part C: code signature of mobileactivationd (superblob, CodeDirectory hashType)
Part D: BbActivationManifestKeyHash / BbProvisioningManifestKeyHash brute-force
        over candidate inputs x candidate digests (expected: no match -> public-key hash)

Usage: python -u scripts/hash_map.py
"""
import hashlib
import os
import plistlib
import struct
import sys
import zipfile

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtensionOID
from pyimg4 import IM4P

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
A = os.path.join(WD, 'analysis')
IPSW = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'

DIGES = [('SHA-1', hashlib.sha1), ('SHA-224', hashlib.sha224),
         ('SHA-256', hashlib.sha256), ('SHA-384', hashlib.sha384),
         ('SHA-512', hashlib.sha512), ('SHA3-256', hashlib.sha3_256),
         ('SHA3-384', hashlib.sha3_384), ('BLAKE2b-512', hashlib.blake2b)]

P = print


def section(t):
    P('\n' + '=' * 78)
    P(t)
    P('=' * 78)


# ---------------------------------------------------------------- Part A
def part_a():
    section('A. BuildManifest component Digest algorithm identification')
    bm = os.path.join(IPSW, 'BuildManifest.plist')
    d = plistlib.load(open(bm, 'rb'))
    man = d['BuildIdentities'][0]['Manifest']
    comps = ['iBoot', 'LLB', 'iBSS', 'iBEC', 'KernelCache', 'DeviceTree', 'BatteryFull']
    for comp in comps:
        if comp not in man:
            continue
        info = man[comp].get('Info', {})
        rel = info.get('Path')
        if not rel:
            P('%-14s no Path (e.g. %s)' % (comp, sorted(info)[:6]))
            continue
        path = os.path.join(IPSW, rel.replace('/', os.sep))
        if not os.path.exists(path):
            P('%-14s MISSING %s' % (comp, rel))
            continue
        data = open(path, 'rb').read()
        target = man[comp].get('Digest')
        if target is None:
            P('%-14s Digest field absent' % comp)
            continue
        test_comp(comp, rel, path, data, target)

    # summary of digest lengths used across the manifest
    lens = {}
    small = []
    for comp, v in man.items():
        g = v.get('Digest')
        if isinstance(g, bytes):
            lens[len(g)] = lens.get(len(g), 0) + 1
            if len(g) == 32:
                small.append((comp, v.get('Info', {}).get('Path', '')))
    P('\nDigest byte-length histogram across identity 0 manifest (%d components): %s'
      % (len(man), lens))
    P('Components with 32-byte (SHA-256-size) digests:')
    for comp, p in sorted(small):
        P('    %-34s %s' % (comp, p))
    P('\nRe-testing three 32-byte-digest components that have local files:')
    n = 0
    for comp, p in sorted(small):
        if not p or n >= 3:
            continue
        path = os.path.join(IPSW, p.replace('/', os.sep))
        if not os.path.exists(path):
            continue
        test_comp(comp, p, path, open(path, 'rb').read(), man[comp]['Digest'])
        n += 1


def test_comp(comp, rel, path, data, target):
    P('%-14s path=%s  file=%d bytes  Digest len=%d' % (comp, rel, len(data), len(target)))
    # variants to hash
    variants = [('whole file', data)]
    try:
        im4p = IM4P(data)
        pl = im4p.payload
        variants.append(('IM4P payload bytes as stored (comp=%s)' % pl.compression, pl.data))
        try:
            dec = pl.decompress()
            variants.append(('IM4P payload decompressed', dec))
        except Exception as e:
            P('    decompress failed: %s' % e)
    except Exception as e:
        P('    IM4P parse failed: %s' % e)
    matched = False
    for vname, blob in variants:
        try:
            blob = bytes(blob)
        except Exception:
            continue
        for dname, fn in DIGES:
            h = fn(blob).digest()
            if h == target:
                P('    MATCH: %s == Manifest[%s].Digest using %s' % (vname, comp, dname))
                matched = True
            elif h[:len(target)] == target:
                P('    MATCH(truncated): %s + %s truncated to %d bytes' % (vname, dname, len(target)))
                matched = True
    if not matched:
        P('    NO match among tested digests; SHA-256(file)=%s' % hashlib.sha256(data).hexdigest()[:32])
        P('                          target        =%s' % target.hex()[:32])


# ---------------------------------------------------------------- Part B
def part_b():
    section('B. root_hash / trustcache containers (IM4P facts)')
    fw = os.path.join(IPSW, 'Firmware')
    for fn in sorted(os.listdir(fw)):
        if not ('root_hash' in fn or 'trustcache' in fn):
            continue
        data = open(os.path.join(fw, fn), 'rb').read()
        try:
            p = IM4P(data)
            pl = p.payload
            raw = pl.data
            try:
                dec = pl.decompress()
            except Exception:
                dec = None
            P('%-38s file=%7d B  IM4P fourcc=%s  payload=%d B  enc=%s comp=%s  head=%s'
              % (fn, len(data), p.fourcc, len(raw), pl.encrypted, pl.compression, raw[:12].hex()))
            if dec is not None and dec is not raw:
                P('%-38s   decompressed=%d B head=%s' % ('', len(dec), dec[:12].hex()))
        except Exception as e:
            P('%-38s PARSE FAIL %s' % (fn, e))
        # IMG4 wrapper present?
        is_img4 = data[16:20] == b'IMG4' or b'IMG4' in data[:32]
        P('%-38s   IMG4 wrapper (IM4M signature) present in file: %s' % ('', is_img4))
    P('\nNote: `isys` = APFS system-volume root hash; `cssy`/`casy` = cryptex/other volume '
      'root hash; `trst`/`trcs`/`trca` = trust cache; `rtsc` = restore trust cache. '
      'Payload header starts 02 00 00 00 ... (hashed-tree root + counters).')


# ---------------------------------------------------------------- Part C
# Apple codesignature magic constants (cs_blobs.h), verified against this binary:
#   0xfade0cc0 = CSMAGIC_EMBEDDED_SIGNATURE (the superblob wrapper)
#   0xfade0c02 = CSMAGIC_CODEDIRECTORY
#   0xfade0c01 = CSMAGIC_REQUIREMENTS
#   0xfade0c00 = CSMAGIC_REQUIREMENT
#   0xfade7171 = CSMAGIC_EMBEDDED_ENTITLEMENTS
#   0xfade7172 = CSMAGIC_EMBEDDED_DER_ENTITLEMENTS
CSMAGIC_SUPERBLOB = 0xfade0cc0
CSMAGIC_CODEDIRECTORY = 0xfade0c02
CSMAGIC_REQUIREMENTS = 0xfade0c01
CSMAGIC_REQUIREMENT = 0xfade0c00
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xfade7171
CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xfade7172
CSMAGIC_BLOBWRAPPER = 0xfade0b01
SLOT_NAMES = {0: 'CodeDirectory', 1: 'Info.plist', 2: 'Requirements', 3: 'ResourceDir',
              4: 'Application', 5: 'Entitlements', 6: 'RepSpecific', 7: 'EntitlementsDER',
              0x10000: 'Signature (CMS)', 0x10001: 'DetachedCMS', 0x10002: 'CMSSignature',
              0x100000: 'LaunchConstraint', 0x100001: 'ConstraintDer'}
HASHTYPE = {0: 'unsupported', 1: 'SHA-1', 2: 'SHA-256', 3: 'SHA-256-truncated',
            4: 'SHA-512'}


def parse_superblob(blob, indent='    '):
    magic, length, count = struct.unpack('>III', blob[:12])
    P('%sSuperBlob(0xfade0cc0) magic=0x%08x length=%d count=%d' % (indent, magic, length, count))
    if magic != CSMAGIC_SUPERBLOB:
        P('%s  NOT an embedded-signature superblob' % indent)
        return None
    slots = {}
    for i in range(count):
        typ, off = struct.unpack('>II', blob[12 + i * 8:20 + i * 8])
        if off + 8 > len(blob):
            P('%s  slot %d type=0x%x off=%d OUT OF RANGE' % (indent, i, typ, off))
            continue
        bm, bl = struct.unpack('>II', blob[off:off + 8])
        slots[typ] = blob[off:off + bl]
        P('%s  index[%d] type=0x%-6x (%-18s) off=%d blobmagic=0x%08x bloblen=%d'
          % (indent, i, typ, SLOT_NAMES.get(typ, '?'), off, bm, bl))
        if bm == CSMAGIC_CODEDIRECTORY and bl <= len(blob) - off:
            cdinfo = parse_cd(blob[off:off + bl], indent + '    ')
            cdinfo['_cd'] = blob[off:off + bl]
            slots[0] = cdinfo
        elif bm in (CSMAGIC_EMBEDDED_ENTITLEMENTS, CSMAGIC_EMBEDDED_DER_ENTITLEMENTS):
            body = blob[off + 8:off + bl]
            P('%s    entitlements head: %r' % (indent, body[:90]))
        elif bm in (CSMAGIC_SUPERBLOB,):
            parse_superblob(blob[off:off + bl], indent=indent + '    ')
        elif bm == CSMAGIC_REQUIREMENTS:
            parse_requirements(blob[off:off + bl], indent + '    ')
        elif bm == CSMAGIC_BLOBWRAPPER or typ in (0x10000, 0x10001, 0x10002):
            oids = scan_cms_oids(blob[off + 8:off + bl])
            P('%s    CMS/PKCS#7 body %d bytes, OIDs found: %s'
              % (indent, bl - 8, oids))
    # self-consistency: recompute each non-CD slot's digest with the CD's hashType and
    # locate it among the CodeDirectory's special slots
    if 0 in slots and isinstance(slots[0], dict):
        cdinfo = slots[0]
        cd = cdinfo.pop('_cd')
        ht = cdinfo['hashType']
        hs = cdinfo['hashSize']
        hoff = cdinfo['hashOffset']
        ns = cdinfo['nSpecialSlots']
        fn = {1: hashlib.sha1, 2: hashlib.sha256, 3: lambda b: hashlib.sha256(b)[:20],
              4: hashlib.sha512}.get(ht)
        P('%s  -- special-slot digest verification (CD hashType=%d %s) --'
          % (indent, ht, HASHTYPE.get(ht, '?')))
        for typ in sorted(k for k in slots if k != 0):
            body = slots[typ]
            if not isinstance(body, bytes) or not fn:
                continue
            d = fn(body).digest()
            found = None
            for s in range(1, ns + 1):
                o = hoff - s * hs
                if o < 0:
                    break
                if cd[o:o + hs] == d:
                    found = s
            P('%s    slot %-5s %-18s digest(%s)=%s special-slot -%s'
              % (indent, '0x%x' % typ, SLOT_NAMES.get(typ, '?'), HASHTYPE.get(ht),
                 d.hex()[:32] + '...', found if found else 'NOT FOUND'))
        for hname, hfn in (('SHA-1', hashlib.sha1), ('SHA-256', hashlib.sha256)):
            P('%s    CDHash candidate (%s of CodeDirectory) = %s'
              % (indent, hname, hfn(cd).hexdigest()))
    return slots


def parse_requirements(blob, indent):
    magic, length, count = struct.unpack('>III', blob[:12])
    P('%sRequirements blob magic=0x%08x len=%d count=%d' % (indent, magic, length, count))
    for i in range(min(count, 16)):
        typ, off = struct.unpack('>II', blob[12 + i * 8:20 + i * 8])
        if off + 8 > len(blob):
            continue
        bm, bl = struct.unpack('>II', blob[off:off + 8])
        P('%s  req[%d] type=0x%x off=%d magic=0x%08x len=%d head=%s'
          % (indent, i, typ, off, bm, bl, blob[off:off + min(bl, 48)].hex()))


def scan_cms_oids(der):
    # crude but honest DER walk: find OID bytes 06 09 2a 86 48 86 f7 0d 01 01 .. and
    # 06 09 60 86 48 01 65 03 04 02 .. (joint-iso-itu-t 2.16.840.1.101.3.4.2)
    known = {
        bytes.fromhex('2a864886f70d010105'): 'sha1WithRSA',
        bytes.fromhex('2a864886f70d01010b'): 'sha256WithRSA',
        bytes.fromhex('2a864886f70d01010c'): 'sha384WithRSA',
        bytes.fromhex('2a864886f70d01010d'): 'sha512WithRSA',
        bytes.fromhex('2a864886f70d01010e'): 'sha224WithRSA',
        bytes.fromhex('608648016503040201'): 'sha256',
        bytes.fromhex('608648016503040202'): 'sha384',
        bytes.fromhex('608648016503040203'): 'sha512',
        bytes.fromhex('608648016503040204'): 'sha224',
        bytes.fromhex('608648016503040205'): 'sha512-224',
        bytes.fromhex('2a864886f70d010101'): 'rsaEncryption',
        bytes.fromhex('2a864884030201'): 'ecdsa-with-SHA1 (secp?)',
        bytes.fromhex('2a864884030202'): 'ecdsa-with-SHA256',
        bytes.fromhex('2a864884030203'): 'ecdsa-with-SHA384',
        bytes.fromhex('2a864884030204'): 'ecdsa-with-SHA512',
        bytes.fromhex('608648016503040301'): 'shake128?',
    }
    found = {}
    i = 0
    while i < len(der) - 10:
        if der[i] == 0x06:
            ln = der[i + 1]
            if ln <= 0x20 and 2 <= ln <= 16:
                body = der[i + 2:i + 2 + ln]
                for k, v in known.items():
                    if body == k or body.startswith(k):
                        found[v] = found.get(v, 0) + 1
                        break
        i += 1
    return found


def parse_cd(cd, indent):
    magic, length, version, flags, hashOffset, identOffset, nSpecialSlots, nCodeSlots, \
        codeLimit, hashSize, hashType, platform, pageSize = struct.unpack('>IIIIIIIIIBBBB', cd[:40])
    P('%sCodeDirectory magic=0x%08x (0xfade0c02) version=0x%x flags=0x%x' % (indent, magic, version, flags))
    P('%s  hashType=%d -> %s   hashSize=%d   nCodeSlots=%d codeLimit=%d nSpecialSlots=%d'
      % (indent, hashType, HASHTYPE.get(hashType, '?'), hashSize, nCodeSlots, codeLimit, nSpecialSlots))
    ident = cd[identOffset:cd.index(b'\x00', identOffset)].decode('utf8', 'replace')
    P('%s  identifier=%r  platform=%d pageSize=%d' % (indent, ident, platform, pageSize))
    return dict(version=version, flags=flags, hashOffset=hashOffset, identOffset=identOffset,
                nSpecialSlots=nSpecialSlots, nCodeSlots=nCodeSlots, codeLimit=codeLimit,
                hashSize=hashSize, hashType=hashType, ident=ident)


def find_code_signature(path):
    data = open(path, 'rb').read()
    if data[:4] not in (b'\xfe\xed\xfa\xce', b'\xce\xfa\xed\xfe',
                        b'\xfe\xed\xfa\xcf', b'\xcf\xfa\xed\xfe',
                        b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca'):
        P('  not a Mach-O: %r' % data[:4])
        return
    magic = data[:4]
    e = '<' if magic in (b'\xce\xfa\xed\xfe', b'\xcf\xfa\xed\xfe', b'\xbe\xba\xfe\xca') else '>'
    if magic in (b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca'):
        P('  fat binary - skipping (rare for this binary)')
        return
    # 64-bit if magic is feedfacf / cffaedfe ; header = 32 bytes, else 28
    hdr = 32 if magic in (b'\xfe\xed\xfa\xcf', b'\xcf\xfa\xed\xfe') else 28
    ncmds, sizeofcmds = struct.unpack(e + 'II', data[16:24])
    P('  Mach-O magic=%s ncmds=%d sizeofcmds=%d header=%d' % (magic.hex(), ncmds, sizeofcmds, hdr))
    off = hdr
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack(e + 'II', data[off:off + 8])
        if cmd == 0x1d:  # LC_CODE_SIGNATURE
            dataoff, datasize = struct.unpack(e + 'II', data[off + 8:off + 16])
            P('  LC_CODE_SIGNATURE dataoff=%d datasize=%d' % (dataoff, datasize))
            parse_superblob(data[dataoff:dataoff + datasize])
            return
        off += cmdsize
    P('  no LC_CODE_SIGNATURE (unsigned / ad-hoc removed)')


def part_c():
    section('C. Code signature of mobileactivationd')
    for rel in [r'analysis\rootfs_extract\usr\libexec\mobileactivationd']:
        p = os.path.join(WD, rel)
        if os.path.exists(p):
            P('%s (%d bytes)' % (rel, os.path.getsize(p)))
            find_code_signature(p)
    # also check a couple of other binaries for comparison
    for rel in [r'analysis\rootfs_extract\usr\libexec\lockdownd',
                r'analysis\rootfs_extract\System\Library\Lockdown\lockdown']:
        p = os.path.join(WD, rel)
        if os.path.exists(p):
            P('\n%s' % rel)
            find_code_signature(p)


# ---------------------------------------------------------------- Part D
def part_d():
    section('D. BbActivationManifestKeyHash brute-force attempt')
    bm = plistlib.load(open(os.path.join(IPSW, 'BuildManifest.plist'), 'rb'))
    bi = bm['BuildIdentities'][0]
    target = bi['BbActivationManifestKeyHash']
    target2 = bi['BbProvisioningManifestKeyHash']
    P('BbActivationManifestKeyHash      = %d bytes: %s' % (len(target), target.hex()))
    P('BbProvisioningManifestKeyHash    = %d bytes: %s' % (len(target2), target2.hex()))
    P('BbFDRSecurityKeyHash             = %d bytes: %r' % (len(bi['BbFDRSecurityKeyHash']), bi['BbFDRSecurityKeyHash']))
    targets = {b'Activation': target, b'Provisioning': target2}

    bbrel = bi['Manifest']['BasebandFirmware']['Info']['Path']
    bbpath = os.path.join(IPSW, bbrel.replace('/', os.sep))
    bb = open(bbpath, 'rb').read()
    P('baseband file: %s (%d bytes, magic=%r)' % (bbrel, len(bb), bb[:4]))

    bbdict = bi['Manifest']['BasebandFirmware']
    candidates = {}
    candidates['bbfw whole file'] = bb
    try:
        z = zipfile.ZipFile(bbpath)
        for n in z.namelist():
            candidates['bbfw zip entry: ' + n] = z.read(n)
    except Exception as e:
        P('zip read failed: %s' % e)
    # plist serialisations of manifest sub-dicts
    import plistlib as pl
    candidates['BasebandFirmware dict (plist xml)'] = pl.dumps(bbdict, fmt=pl.FMT_XML)
    candidates['BasebandFirmware dict (plist bin)'] = pl.dumps(bbdict, fmt=pl.FMT_BINARY)
    candidates['BasebandFirmware[Info] dict (xml)'] = pl.dumps(bbdict['Info'], fmt=pl.FMT_XML)
    for k, v in bbdict.items():
        if isinstance(v, bytes):
            candidates['BasebandFirmware[%s] raw bytes' % k] = v
    # whole BuildManifest identity without Baseband, plus UniqueBuildID / chip ids
    for k in ('UniqueBuildID', 'BbChipID'):
        v = bi.get(k)
        if isinstance(v, bytes):
            candidates['identity[%s]' % k] = v
    # Misc-HashTableBody alone / header+body concatenated
    for suffix in ('', 'header'):
        pass

    P('\n%-46s %s' % ('candidate input', 'result'))
    hits = []
    for cname, blob in candidates.items():
        if not isinstance(blob, (bytes, bytearray)):
            continue
        for dname, fn in DIGES:
            h = fn(bytes(blob)).digest()
            for tname, t in targets.items():
                if h == t:
                    hits.append((cname, dname, 'exact', tname))
                elif h[:len(t)] == t:
                    hits.append((cname, dname, 'trunc-prefix', tname))
                elif len(h) >= len(t) and h[-len(t):] == t:
                    hits.append((cname, dname, 'trunc-suffix', tname))
                elif len(h) > len(t):
                    for start in range(0, len(h) - len(t) + 1, 8):
                        if h[start:start + len(t)] == t:
                            hits.append((cname, dname, 'window@%d' % start, tname))
                            break
    if hits:
        for h in hits:
            P('  MATCH: %s via %s (%s) -> %s' % h)
    else:
        P('  NO MATCH: %d candidate inputs x %d digests x 2 targets.'
          % (len(candidates), len(DIGES)))
    P('  (expected result: BbActivationManifestKeyHash is a hash of a baseband '
      'PROVISIONING public key held in Apple/baseband-factory infrastructure, not a '
      'hash of any file shipped in the IPSW.)')
    return len(candidates), len(hits)


if __name__ == '__main__':
    part_a()
    part_b()
    part_c()
    part_d()
