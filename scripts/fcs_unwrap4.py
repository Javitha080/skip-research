import base64
import binascii
import hashlib
import hmac as hmac_mod
import json
import os
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_unwrap_with_padding
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
base = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'
OUT = os.path.join(WD, 'analysis')

priv = serialization.load_pem_private_key(
    open(os.path.join(OUT, 'fcs_key.pem'), 'rb').read(), password=None)

AEA = os.path.join(base, '141-10105-224.dmg.aea')
fh = open(AEA, 'rb')
hdr = fh.read(1 << 16)

# --- header: AEA1 + ver/flags/ctxlen + context block, then TLVs ---
print('magic: %r  ver=%d flags=%d ctxlen=%d' % (
    hdr[:4], struct.unpack('<I', hdr[4:8])[0], struct.unpack('<I', hdr[8:12])[0],
    struct.unpack('<I', hdr[12:16])[0]))
ctxlen = struct.unpack('<I', hdr[12:16])[0]
print('context: %r' % hdr[16:16 + ctxlen])


def tlv(name):
    k = name.encode() + b'\x00'
    i = hdr.find(k)
    if i < 0:
        return None
    ln = struct.unpack('<I', hdr[i - 4:i])[0]
    return hdr[i + len(k):i - 4 + ln]


auth_b64 = tlv('com.apple.wkms.auth-data')
saks_raw = tlv('saksKey')
fcs_raw = tlv('com.apple.wkms.fcs-response')
url_raw = tlv('com.apple.wkms.fcs-key-url')
auth = base64.b64decode(auth_b64)
print('\nauth-data: %d b64 chars -> %d bytes' % (len(auth_b64), len(auth)))
print('auth hex: %s' % auth.hex())
print('saks    : %r' % saks_raw)
print('fcs-url : %r' % url_raw)

# ASN.1 walk of auth-data
try:
    from asn1 import Decoder

    def walk(buf, depth=0, limit=40):
        d = Decoder()
        d.start(buf)
        n = 0
        while not d.eof() and n < limit:
            try:
                tag, val = d.read()
            except Exception:
                break
            ind = '  ' * depth
            if isinstance(val, (bytes, bytearray)):
                print('%stag=%r len=%d head=%s' % (ind, tag, len(val), bytes(val)[:24].hex()))
                if len(val) > 2 and val[0] == 0x30:
                    walk(bytes(val), depth + 1, limit)
            else:
                print('%stag=%r val=%r' % (ind, tag, val))
            n += 1
    print('\n--- auth-data ASN.1 ---')
    walk(auth)
except Exception as e:
    print('asn1 walk failed:', e)

fcs = json.loads(fcs_raw)
er = base64.b64decode(fcs['enc-request'])
wk = base64.b64decode(fcs['wrapped-key'])
print('\nenc-request %d: %s' % (len(er), er.hex()))
print('wrapped-key %d: %s' % (len(wk), wk.hex()))

Z = priv.exchange(ec.ECDH(),
                  ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), er))
static_pub = priv.public_key()
print('Z: %s' % Z.hex())
print('static pub: %s' % static_pub.public_bytes(
    serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint).hex())

# --- payload head ---
fh.seek(0x884)
payload = fh.read(1 << 20)
fh.close()
print('\npayload @0x884 head: %s' % payload[:32].hex())

# --- build KEK candidates ---
ikms = {'Z': Z, 'Z+er': Z + er, 'er+Z': er + Z,
        'Z+spub': Z + static_pub.public_bytes(serialization.Encoding.X962,
                                              serialization.PublicFormat.UncompressedPoint)}
infos = [b'', url_raw, b'com.apple.wkms.url', b'https://wkms.sd.apple.com',
         b'fcs', b'AEA', b'wrapped-key', b'enc-request', auth, saks_raw]
salts = [None, b'', er]

keks = {}
for iname, ikm in ikms.items():
    for info in infos:
        for salt in salts:
            for hname, halg in (('256', hashes.SHA256()), ('384', hashes.SHA384())):
                for ln in (32, 16):
                    k = HKDF(algorithm=halg, length=ln, salt=salt, info=info).derive(ikm)
                    keks['hkdf%s|ikm=%s|salt=%r|info=%r|len=%d' % (
                        hname, iname, salt, info[:24], ln)] = k
# NIST SP800-56A concat KDF
for info in infos:
    out = b''
    ctr = 1
    while len(out) < 32:
        out += hashlib.sha256(ctr.to_bytes(4, 'big') + Z + info).digest()
        ctr += 1
    keks['nist256|oi=%r' % info[:24]] = out[:32]
keks['sha256(Z)'] = hashlib.sha256(Z).digest()
keks['sha384(Z)[:32]'] = hashlib.sha384(Z).digest()[:32]
keks['Z'] = Z
keks['Z[:16]'] = Z[:16]
keks['sha256(er)'] = hashlib.sha256(er).digest()

print('\ntrying %d KEKs' % len(keks))
hits = []
for name, k in keks.items():
    if len(k) not in (16, 24, 32):
        continue
    # A) AES-GCM: whole 48 bytes = ct(32) || tag(16)
    for nonce in (b'\x00' * 12, b'\x00' * 16, b'\x00' * 8):
        for aad in (None, b'', er, auth):
            try:
                pt = AESGCM(k).decrypt(nonce, wk, aad)
                hits.append(('GCM n=%d aad=%r' % (len(nonce), aad[:8] if aad else aad), name, pt))
            except Exception:
                pass
    # B) HMAC check
    for msg, exp in ((wk[:32], wk[32:]), (er, wk[:32]), (auth, wk[:32])):
        try:
            if hmac_mod.compare_digest(
                    hmac_mod.new(k, msg, hashlib.sha256).digest(), exp[:32]):
                hits.append(('HMAC-SHA256', name, exp))
        except Exception:
            pass
    # C) AES key wrap RFC3394 / RFC5649
    try:
        hits.append(('AESKW3394', name, aes_key_unwrap(k, wk)))
    except Exception:
        pass
    try:
        hits.append(('AESKW5649', name, aes_key_unwrap_with_padding(k, wk)))
    except Exception:
        pass

print('%d authenticated hits' % len(hits))
for mode, name, pt in hits:
    print('  [%s] %s\n      -> %d: %s' % (mode, name, len(pt), pt.hex()))

# --- test any candidate content key against the payload ---
def looks(pt):
    if len(pt) < 40:
        return False
    return (pt[:4] in (b'pbze', b'NXSB', b'koly', b'bvx1', b'bvx2')
            or pt[32:36] == b'NXSB' or pt[:4] == b'\x00\x00\x00\x00')


def test_key(tag, K):
    ok = False
    if len(K) in (16, 24, 32):
        for cs in (4096, 1024, 512, 16000):
            try:
                pt = AESGCM(K).decrypt(payload[:12], payload[12:12 + cs + 16], None)
                if looks(pt):
                    print('  *** GCM chunk=%d %s OK -> %s' % (cs, tag, pt[:40].hex()))
                    ok = True
            except Exception:
                pass
        # XTS
        for xkey in ([K] if len(K) == 32 else []) + ([K + K] if len(K) in (16, 32) else []):
            if len(xkey) not in (32, 64):
                continue
            for tweak in (b'\x00' * 16, (0).to_bytes(16, 'little')):
                try:
                    c = Cipher(algorithms.AES(xkey), modes.XTS(tweak)).decryptor()
                    pt = c.update(payload[:64]) + c.finalize()
                    if looks(pt):
                        print('  *** XTS keylen=%d tweak=%s %s OK -> %s' % (
                            len(xkey), tweak[:4].hex(), tag, pt[:40].hex()))
                        ok = True
                except Exception:
                    pass
        # CTR / CBC zero IV
        for mname, mode in (('CTR', modes.CTR(b'\x00' * 16)),
                            ('CBC', modes.CBC(b'\x00' * 16))):
            try:
                c = Cipher(algorithms.AES(K), mode).decryptor()
                pt = c.update(payload[:64]) + c.finalize()
                if looks(pt):
                    print('  *** %s %s OK -> %s' % (mname, tag, pt[:40].hex()))
                    ok = True
            except Exception:
                pass
    return ok


tested = 0
for mode, name, pt in hits:
    for K in (pt, pt[:32], pt[:16], pt[:40] if len(pt) >= 40 else None):
        if K is None or len(K) not in (16, 32):
            continue
        tested += 1
        test_key('%s/%s' % (mode, name), K)
for name, k in keks.items():
    if len(k) in (16, 32):
        tested += 1
        test_key('direct:' + name, k)
print('tested %d key candidates against payload' % tested)
