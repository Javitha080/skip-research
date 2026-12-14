import base64
import binascii
import os
import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
base = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'
OUT = os.path.join(WD, 'analysis')

# ---- 1. the key served by fcs-key-url ----
pem = open(os.path.join(OUT, 'fcs_key.pem'), 'rb').read()
print('PEM bytes:', len(pem))
print(pem.decode())
key = serialization.load_pem_private_key(pem, password=None)
print('type:', type(key).__name__, 'curve:', key.curve.name, 'key_size:', key.curve.key_size)
pub = key.public_key()
print('public point x:', binascii.hexlify(pub.public_numbers().x.to_bytes(48, 'big')).decode())
print('public point y:', binascii.hexlify(pub.public_numbers().y.to_bytes(48, 'big')).decode())
open(os.path.join(OUT, 'fcs_pub_uncompressed.bin'), 'wb').write(
    pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))
open(os.path.join(OUT, 'fcs_pub_compressed.bin'), 'wb').write(
    pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint))
print('uncompressed len', len(pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)))
print('compressed len', len(pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)))

# ---- 2. pull enc-request / wrapped-key out of the AEA header ----
f = open(base + '\\141-10105-224.dmg.aea', 'rb')
hdr = f.read(65536)
f.close()

def tlv_value(hdr, key):
    k = (key + '\x00').encode()
    i = hdr.find(k)
    if i < 0:
        return None
    ln = struct.unpack('<I', hdr[i - 4:i])[0]
    body = hdr[i + len(k):i - 4 + ln]
    return body

enc_req = tlv_value(hdr, 'com.apple.wkms.fcs-response')
print('\nfcs-response raw:', enc_req)
import json
j = json.loads(enc_req)
er = base64.b64decode(j['enc-request'])
wk = base64.b64decode(j['wrapped-key'])
print('enc-request  %d bytes: %s' % (len(er), binascii.hexlify(er).decode()))
print('wrapped-key  %d bytes: %s' % (len(wk), binascii.hexlify(wk).decode()))
open(os.path.join(OUT, 'enc_request.bin'), 'wb').write(er)
open(os.path.join(OUT, 'wrapped_key.bin'), 'wb').write(wk)

# ---- 3. structure analysis ----
print('\n--- structure guesses ---')
print('er[0]=0x%02x  wk[0]=0x%02x' % (er[0], wk[0]))
# uncompressed EC point is 0x04 || X(48) || Y(48) = 97; compressed = 0x02/03 || X(48) = 49
for name, b in [('enc-request', er), ('wrapped-key', wk)]:
    print('%s: len=%d' % (name, len(b)))
    if b[0] in (0x02, 0x03) and len(b) == 49:
        print('   -> compressed EC point')
    if b[0] == 0x04 and len(b) == 97:
        print('   -> uncompressed EC point')

# ---- 4. try ECDH + HKDF + AES key unwrap ----
print('\n--- try constructions ---')

def try_ecies(label, peer_pub_bytes, blob):
    try:
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), peer_pub_bytes)
    except Exception as e:
        print('%s: bad peer point: %s' % (label, e))
        return None
    try:
        shared = key.exchange(ec.ECDH(), peer)
    except Exception as e:
        print('%s: exchange failed: %s' % (label, e))
        return None
    print('%s: shared=%s' % (label, binascii.hexlify(shared).decode()))
    for kdf_name, kdf in [
        ('HKDF-sha256-32', HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b'')),
        ('HKDF-sha384-32', HKDF(algorithm=hashes.SHA384(), length=32, salt=None, info=b'')),
        ('HKDF-sha256-16', HKDF(algorithm=hashes.SHA256(), length=16, salt=None, info=b'')),
        ('raw32', None),
    ]:
        if kdf is None:
            kk = shared[:32]
        else:
            kk = kdf.derive(shared)
        print('   %-16s key=%s' % (kdf_name, binascii.hexlify(kk).decode()))
    return shared

# if er is an ephemeral point (compressed49 or uncompressed 97)
if len(er) in (49, 97):
    try_ecies('er-as-peer', er, wk)

# maybe wrapped-key48 bytes = 0x02/03 || X(47)? unlikely.
# try: wk is AES-key-wrap of a 32-byte key (needs 40 bytes) -> no
# try: wk = 48-byte = X||Y of a point? or raw key + tag
print('\nwk len 48 -> could be AES-256 key(32)+tag(16), or point X||Y(48)')

# ---- 5. maybe the whole thing is simpler: the key IS the content key ----
print('\n--- direct-use probes on payload ---')
f = open(base + '\\141-10105-224.dmg.aea', 'rb')
f.seek(0x884)
payload = f.read(65536)
f.close()
print('payload head:', binascii.hexlify(payload[:32]).decode())

priv32 = key.private_numbers().private_value.to_bytes(48, 'big')
for nm, kb in [('priv32-low', priv32[-32:]), ('priv32-high', priv32[:32]),
               ('pub-x32', pub.public_numbers().x.to_bytes(48, 'big')[-32:])]:
    try:
        pt = AESGCM(kb).decrypt(payload[:12], payload[12:12+64], None)
        print('%s AESGCM OK -> %s' % (nm, binascii.hexlify(pt).decode()))
    except Exception:
        pass
