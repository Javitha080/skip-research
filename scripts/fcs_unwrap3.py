import base64
import binascii
import hashlib
import json
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
base = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'
OUT = WD + r'\analysis'

key = serialization.load_pem_private_key(open(OUT + r'\fcs_key.pem', 'rb').read(), password=None)
hdr = open(base + r'\141-10105-224.dmg.aea', 'rb').read(65536)
K = b'com.apple.wkms.fcs-response\x00'
i = hdr.find(K)
ln = struct.unpack('<I', hdr[i - 4:i])[0]
j = json.loads(hdr[i + len(K):i - 4 + ln])
er = base64.b64decode(j['enc-request'])
wk = base64.b64decode(j['wrapped-key'])

shared = key.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), er))
print('Z =', binascii.hexlify(shared).decode())

INFOS = [b'', b'fcs', b'FCS', b'AEA', b'aea', b'wkms', b'WKMS', b'enc-request',
         b'wrapped-key', b'com.apple.wkms', b'com.apple.wkms.fcs',
         b'fcs-key', b'content-key', b'ContentKey', b'Apple', b'apple']
SALTS = [None, b'', b'wkms', b'AEA']

keks = {}
for info in INFOS:
    for salt in SALTS:
        try:
            k = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(shared)
            keks['hkdf256|salt=%r|info=%r' % (salt, info)] = k
        except Exception:
            pass
        try:
            k = HKDF(algorithm=hashes.SHA384(), length=32, salt=salt, info=info).derive(shared)
            keks['hkdf384|salt=%r|info=%r' % (salt, info)] = k
        except Exception:
            pass

# NIST SP800-56A concatenation KDF
def concat_kdf(z, other, h=hashes.SHA256(), outlen=32):
    out = b''
    ctr = 1
    while len(out) < outlen:
        d = hashlib.sha256 if isinstance(h, hashes.SHA256) else hashlib.sha384
        out += d(ctr.to_bytes(4, 'big') + z + other).digest()
        ctr += 1
    return out[:outlen]

for info in INFOS:
    keks['nist256|oi=%r' % info] = concat_kdf(shared, info)
    keks['nist384|oi=%r' % info] = concat_kdf(shared, info, hashes.SHA384())
keks['sha256(z)'] = hashlib.sha256(shared).digest()
keks['z'] = shared

print('trying %d KEKs' % len(keks))
hits = []
for name, kek in keks.items():
    # A) RFC3394 AES key unwrap 48 -> 40
    try:
        out = aes_key_unwrap(kek, wk)
        hits.append(('AESKW', name, out))
    except Exception:
        pass
    # B) AES-GCM, various nonces
    for nl, nv in [(12, b'\x00' * 12), (16, b'\x00' * 16), (12, wk[:12]), (16, wk[:16])]:
        try:
            pt = AESGCM(kek).decrypt(nv, wk[nl:], None)
            hits.append(('GCM(n=%d,%s)' % (nl, nv[:4].hex()), name, pt))
        except Exception:
            pass
    # C) CBC/CTR with IV = wk[:16], decrypt wk[16:]
    for mname, mode in [('CBC', modes.CBC(wk[:16])), ('CTR', modes.CTR(wk[:16]))]:
        try:
            d = Cipher(algorithms.AES(kek), mode).decryptor()
            pt = d.update(wk[16:]) + d.finalize()
            hits.append((mname + '(iv=wk[:16])', name, pt))
        except Exception:
            pass
    # D) plain ECB/CBC-zero of full 48
    for mname, mode in [('ECB', modes.ECB()), ('CBC0', modes.CBC(b'\x00' * 16))]:
        try:
            d = Cipher(algorithms.AES(kek), mode).decryptor()
            pt = d.update(wk) + d.finalize()
            hits.append((mname, name, pt))
        except Exception:
            pass

print('\n%d successful unwraps' % len(hits))
for mode, name, pt in hits:
    print('  [%s] %s\n      -> %d: %s' % (mode, name, len(pt), binascii.hexlify(pt).decode()))

# judge: does any result look like a key? test against payload
f = open(base + r'\141-10105-224.dmg.aea', 'rb')
f.seek(0x884)
payload = f.read(1 << 20)
f.close()

print('\n--- testing any 16/32/40-byte results against payload ---')
tested = 0
for mode, name, pt in hits:
    keys = []
    if len(pt) in (16, 24, 32):
        keys.append(pt)
    if len(pt) == 40:
        keys.append(pt[:32]); keys.append(pt[:16])
    if len(pt) == 48:
        keys.append(pt[:32]); keys.append(pt[16:48]); keys.append(pt[:16])
    for kk in keys:
        if len(kk) not in (16, 24, 32):
            continue
        tested += 1
        # GCM with payload nonce
        try:
            out = AESGCM(kk).decrypt(payload[:12], payload[12:12+64], None)
            print('  *** PAYLOAD GCM OK [%s] %s -> %s' % (mode, name, binascii.hexlify(out).decode()))
        except Exception:
            pass
        # CTR zero
        try:
            d = Cipher(algorithms.AES(kk), modes.CTR(b'\x00'*16)).decryptor()
            out = d.update(payload[:64]) + d.finalize()
            if out[:4] in (b'pbze', b'NXSB', b'\x00\x00\x00\x00', b'bvx2'):
                print('  *** PAYLOAD CTR OK [%s] %s -> %s' % (mode, name, binascii.hexlify(out[:16]).decode()))
        except Exception:
            pass
print('tested %d key candidates' % tested)
