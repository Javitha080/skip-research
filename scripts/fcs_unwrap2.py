import base64
import binascii
import hashlib
import json
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_wrap
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
base = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'
OUT = WD + r'\analysis'

key = serialization.load_pem_private_key(open(OUT + r'\fcs_key.pem', 'rb').read(), password=None)
static_pub = key.public_key()
print('static key:', key.curve.name, 'priv=%s' % binascii.hexlify(
    key.private_numbers().private_value.to_bytes(32, 'big')).decode())
print('static pub x=%s' % binascii.hexlify(
    static_pub.public_numbers().x.to_bytes(32, 'big')).decode())

hdr = open(base + r'\141-10105-224.dmg.aea', 'rb').read(65536)
KEY = b'com.apple.wkms.fcs-response\x00'
i = hdr.find(KEY)
ln = struct.unpack('<I', hdr[i - 4:i])[0]
j = json.loads(hdr[i + len(KEY):i - 4 + ln])
er = base64.b64decode(j['enc-request'])
wk = base64.b64decode(j['wrapped-key'])
print('\nenc-request (ephemeral pub) %d: %s' % (len(er), binascii.hexlify(er).decode()))
print('wrapped-key %d: %s' % (len(wk), binascii.hexlify(wk).decode()))

# ECDH: our static private  x  their ephemeral public
eph_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), er)
shared = key.exchange(ec.ECDH(), eph_pub)
print('\nECDH shared secret: %s' % binascii.hexlify(shared).decode())

# derive candidate KEKs
cands = {}
for label, kdf in [
    ('hkdf-sha256-32', HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b'')),
    ('hkdf-sha256-16', HKDF(algorithm=hashes.SHA256(), length=16, salt=None, info=b'')),
    ('hkdf-sha384-32', HKDF(algorithm=hashes.SHA384(), length=32, salt=None, info=b'')),
    ('hkdf-sha512-32', HKDF(algorithm=hashes.SHA512(), length=32, salt=None, info=b'')),
    ('sha256(shared)', None),
]:
    if kdf is None:
        cands[label] = hashlib.sha256(shared).digest()
    else:
        cands[label] = kdf.derive(shared)
cands['raw32'] = shared[:32]
cands['raw16'] = shared[:16]

print('\n--- derive + unwrap attempts on48-byte wrapped-key ---')
results = {}
for name, kek in cands.items():
    # 1) RFC3394 AES key unwrap (48 -> 40)
    try:
        out = aes_key_unwrap(kek if len(kek) in (16, 24, 32) else kek[:32], wk)
        print('  [AESKW ] %-18s -> %d: %s' % (name, len(out), binascii.hexlify(out).decode()))
        results[(name, 'aeskw')] = out
    except Exception as e:
        pass
    # 2) AES-GCM, zero nonce
    for nlen in (12, 16):
        for nk in (kek if len(kek) in (16, 24, 32) else kek[:32],):
            try:
                pt = AESGCM(nk).decrypt(b'\x00' * nlen, wk, None)
                print('  [GCM%d  ] %-18s -> %d: %s' % (nlen, name, len(pt), binascii.hexlify(pt).decode()))
                results[(name, 'gcm%d' % nlen)] = pt
            except Exception:
                pass
    # 3) AES-ECB / CBC zero-IV on the 48 bytes
    for mode_name, mode in [('ECB', modes.ECB()), ('CBC0', modes.CBC(b'\x00' * 16))]:
        try:
            kk = kek if len(kek) in (16, 24, 32) else kek[:32]
            dec = Cipher(algorithms.AES(kk), mode).decryptor()
            pt = dec.update(wk) + dec.finalize()
            print('  [%-6s] %-18s -> %s' % (mode_name, name, binascii.hexlify(pt).decode()))
            results[(name, mode_name)] = pt
        except Exception:
            pass

# also try: wk is X||Y of a point? 48 bytes = not a valid P-256 point (65 needed)
# try: first 32 of wk as AES key on payload
print('\n--- use candidate keys against payload ---')
f = open(base + r'\141-10105-224.dmg.aea', 'rb')
f.seek(0x884)
payload = f.read(1 << 20)
f.close()
print('payload head:', binascii.hexlify(payload[:16]).decode())

try_keys = {}
for (n, m), v in results.items():
    if len(v) in (16, 24, 32):
        try_keys['%s/%s' % (n, m)] = v
    if len(v) == 40:
        try_keys['%s/%s[:32]' % (n, m)] = v[:32]
for n, v in cands.items():
    if len(v) in (16, 32):
        try_keys['raw:' + n] = v

for kn, kk in try_keys.items():
    # GCM: try nonce = first12 of payload, ct after
    for nlen in (12,):
        try:
            pt = AESGCM(kk).decrypt(payload[:nlen], payload[nlen:nlen + 64], None)
            print('  PAYLOAD GCM OK with %s -> %s' % (kn, binascii.hexlify(pt).decode()))
        except Exception:
            pass
    # CTR zero IV
    try:
        dec = Cipher(algorithms.AES(kk), modes.CTR(b'\x00' * 16)).decryptor()
        pt = dec.update(payload[:64]) + dec.finalize()
        if pt[:4] in (b'pbze', b'\x00\x00\x00\x00') or pt[:4] == b'NXSB':
            print('  PAYLOAD CTR OK with %s -> %s' % (kn, binascii.hexlify(pt[:16]).decode()))
    except Exception:
        pass
print('\ndone')
