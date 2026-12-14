"""Validate the HPKE implementation in hpke_unwrap.py against RFC 9180 A.3.1
(DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, base mode).

If this passes, the primitives in hpke_unwrap.py are correct and any FCS
failure means the FCS wrap uses different suite/mode/info parameters.
"""
import sys, os, struct, hmac, hashlib
sys.path.insert(0, os.path.dirname(__file__))
from hpke_unwrap import hkdf_extract, hkdf_expand, labeled_extract, labeled_expand, SUITE_KEM, SUITE_HPKE

# A.3 suite is AES-128-GCM -> aead_id 0x0001 (SUITE_HPKE in hpke_unwrap.py uses 0x0002)
SUITE_HPKE_A3 = (b'HPKE' + struct.pack('>H', 0x0010) + struct.pack('>H', 0x0001) + struct.pack('>H', 0x0001))
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

# --- RFC 9180 Appendix A.3.1 ---------------------------------------------
SK_RM = bytes.fromhex('f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2')
PK_EM = bytes.fromhex(
    '04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325'
    'ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4')
EXP_SHARED = bytes.fromhex('c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8')
INFO = bytes.fromhex('4f6465206f6e2061204772656369616e2055726e')  # "Ode on a Grecian Urn"
EXP_KSC = bytes.fromhex(
    '00b88d4e6d91759e65e87c470e8b9141113e9ad5f0c8ceefc1e088c82e6980500798e486f9c9c09c9b5c753ac72d6005de254c607d1b534ed11d493ae1c1d9ac85')
EXP_KEY = bytes.fromhex('868c066ef58aae6dc589b6cfdd18f97e')       # AES-128
EXP_NONCE = bytes.fromhex('4e0bc5018beba4bf004cca59')

ok = True

# 1) DHKEM Decap
priv = ec.derive_private_key(int.from_bytes(SK_RM, 'big'), ec.SECP256R1())
pkE = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), PK_EM)
dh = priv.exchange(ec.ECDH(), pkE)
pkR = priv.public_key().public_bytes(serialization.Encoding.X962,
                                     serialization.PublicFormat.UncompressedPoint)
eae_prk = labeled_extract(b'', b'eae_prk', dh, SUITE_KEM)
shared = labeled_expand(eae_prk, b'shared_secret', PK_EM + pkR, 32, SUITE_KEM)
print('shared_secret :', shared.hex())
print('expected      :', EXP_SHARED.hex(), '->', 'OK' if shared == EXP_SHARED else 'FAIL')
ok &= shared == EXP_SHARED

# 2) Key schedule (base mode, info = "Ode on a Grecian Urn", AES-128-GCM)
psk_id_hash = labeled_extract(b'', b'psk_id_hash', b'', SUITE_HPKE_A3)
info_hash = labeled_extract(b'', b'info_hash', INFO, SUITE_HPKE_A3)
ksc = b'\x00' + psk_id_hash + info_hash
print('ksc           :', ksc.hex())
print('expected      :', EXP_KSC.hex(), '->', 'OK' if ksc == EXP_KSC else 'FAIL')
ok &= ksc == EXP_KSC

secret = labeled_extract(shared, b'secret', b'', SUITE_HPKE_A3)   # psk empty in base mode
key = labeled_expand(secret, b'key', ksc, 16, SUITE_HPKE_A3)      # AES-128 -> Nk=16
nonce = labeled_expand(secret, b'base_nonce', ksc, 12, SUITE_HPKE_A3)
print('key           :', key.hex(), '->', 'OK' if key == EXP_KEY else 'FAIL')
print('base_nonce    :', nonce.hex(), '->', 'OK' if nonce == EXP_NONCE else 'FAIL')
ok &= key == EXP_KEY and nonce == EXP_NONCE

print('\nRESULT:', 'HPKE PRIMITIVES CORRECT' if ok else 'BUG IN PRIMITIVES')
sys.exit(0 if ok else 1)
