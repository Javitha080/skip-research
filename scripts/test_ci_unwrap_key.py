"""Round-trip test for ci_unwrap_key.py.

Builds a synthetic profile-1 AEA prologue in memory, HPKE-seals a random
32-byte content key to a throwaway P-256 key, then drives the exact functions
the CI script uses:

    parse_prologue  -> hpke_open -> verify_root -> _decrypt_root_header

Passing means the refactored code produces the right key and that the
root-HMAC oracle accepts it.  The oracle is independent of the HPKE path
(plain HKDF + HMAC-SHA256), so a pass covers both halves.

    python scripts/test_ci_unwrap_key.py
"""
import base64
import hashlib
import hmac
import json
import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import ci_unwrap_key as C


# --------------------------------------------------------------------------
# HPKE seal - the mirror of C.hpke_open, so the test is a true round trip
# --------------------------------------------------------------------------
def hpke_seal(priv_pem, plaintext):
    """Seal `plaintext` to the public half of priv_pem. Returns (enc, ct)."""
    priv = serialization.load_pem_private_key(priv_pem, password=None)
    pkR = priv.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

    skE = ec.generate_private_key(ec.SECP256R1())
    pkE = skE.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

    dh = skE.exchange(ec.ECDH(), priv.public_key())
    eae_prk = C.labeled_extract(b'', b'eae_prk', dh, C.SUITE_KEM)
    shared_secret = C.labeled_expand(eae_prk, b'shared_secret', pkE + pkR, 32, C.SUITE_KEM)

    psk_id_hash = C.labeled_extract(b'', b'psk_id_hash', b'', C.SUITE_HPKE)
    info_hash = C.labeled_extract(b'', b'info_hash', b'', C.SUITE_HPKE)
    ksc = b'\x00' + psk_id_hash + info_hash          # mode_base

    secret = C.labeled_extract(shared_secret, b'secret', b'', C.SUITE_HPKE)
    key = C.labeled_expand(secret, b'key', ksc, 32, C.SUITE_HPKE)
    nonce = C.labeled_expand(secret, b'base_nonce', ksc, 12, C.SUITE_HPKE)
    return pkE, AESGCM(key).encrypt(nonce, plaintext, b'')


# --------------------------------------------------------------------------
# Synthetic AEA prologue
# --------------------------------------------------------------------------
def build_aea(path, fcs_priv_pem):
    symkey = os.urandom(32)
    salt = os.urandom(32)

    enc, ct = hpke_seal(fcs_priv_pem, symkey)
    fcs = json.dumps({'enc-request': base64.b64encode(enc).decode(),
                      'wrapped-key': base64.b64encode(ct).decode()}).encode()

    def tlv(k, v):
        body = k + b'\x00' + v
        return struct.pack('<I', 4 + len(body)) + body

    auth = tlv(b'com.apple.wkms.fcs-key-url',
               b'https://wkms-public.apple.com/fcs-keys/TEST')
    auth += tlv(b'com.apple.wkms.fcs-response', fcs)

    profile = 1
    scrypt = 0
    prologue = (b'AEA1' + profile.to_bytes(3, 'little') + bytes([scrypt]) +
                struct.pack('<I', len(auth)) + auth)
    # profile 1 carries no signature and no embedded public key
    p = 12 + len(auth)

    # root header: raw_size, container_size, seg_size, spc, comp, csum
    raw_size = 4096 * 256
    rh = struct.pack('<QQII', raw_size, 8000, 4096, 256) + bytes([ord('e'), 2]) + b'\x00' * 22
    assert len(rh) == 48

    # derive the root key the same way the decryptor does
    amk = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
               info=b'AEA_AMK' + struct.pack('<I', profile | (scrypt << 24))
               ).derive(symkey)
    rhek = HKDF(algorithm=hashes.SHA256(), length=80,
                salt=b'', info=b'AEA_RHEK').derive(amk)

    enc_root = Cipher(algorithms.AES(rhek[32:64]),
                      modes.CTR(rhek[64:80])).encryptor().update(rh)
    first_cluster_hmac = os.urandom(32)
    root_hmac = hmac.new(rhek[:32], first_cluster_hmac + auth + enc_root +
                         struct.pack('<Q', len(first_cluster_hmac) + len(auth)),
                         hashlib.sha256).digest()

    with open(path, 'wb') as fh:
        fh.write(prologue + salt + root_hmac + enc_root + first_cluster_hmac)

    return dict(symkey=symkey, raw_size=raw_size, salt=salt, auth=auth,
                enc_root=enc_root, first=first_cluster_hmac, root_hmac=root_hmac,
                profile=profile, scrypt=scrypt, p=p)


def main():
    fcs_key = ec.generate_private_key(ec.SECP256R1())
    fcs_pem = fcs_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption())

    tmp = tempfile.mkdtemp()
    aea = os.path.join(tmp, 'synthetic.dmg.aea')
    expect = build_aea(aea, fcs_pem)

    # --- parse -----------------------------------------------------------
    pr = C.parse_prologue(aea)
    assert pr['profile'] == expect['profile'], pr['profile']
    assert pr['scrypt'] == expect['scrypt']
    assert pr['auth'] == expect['auth'], 'auth data did not round-trip'
    assert pr['main_salt'] == expect['salt']
    assert pr['root_hmac'] == expect['root_hmac'], 'root hmac did not round-trip'
    assert pr['enc_root_hdr'] == expect['enc_root']
    assert pr['first_cluster_hmac'] == expect['first']
    assert 'com.apple.wkms.fcs-response' in pr['md']
    print('parse_prologue OK (profile=%d, %d TLVs)' % (pr['profile'], len(pr['md'])))

    # --- key load from file --------------------------------------------
    keyfile = os.path.join(tmp, 'fcs.pem')
    with open(keyfile, 'wb') as fh:
        fh.write(fcs_pem)
    loaded = C.load_fcs_key(type('A', (), {'fcs_key_file': keyfile})(), pr)
    assert loaded == fcs_pem, 'FCS key file did not load'

    # --- key load from env ---------------------------------------------
    # the secret is .strip()'d on load, so compare normalized forms
    os.environ['FCS_KEY_PEM'] = fcs_pem.decode()
    env_loaded = C.load_fcs_key(type('A', (), {'fcs_key_file': None})(), pr)
    assert env_loaded.strip() == fcs_pem.strip(), 'FCS key env did not load'
    del os.environ['FCS_KEY_PEM']
    print('load_fcs_key OK (file + env)')

    # --- HPKE unwrap ----------------------------------------------------
    # use the env-loaded key: that is the exact object CI feeds to hpke_open,
    # and it has been .strip()'d of its trailing newline
    fcs = json.loads(pr['md']['com.apple.wkms.fcs-response'])
    enc = base64.b64decode(fcs['enc-request'])
    ct = base64.b64decode(fcs['wrapped-key'])
    got = C.hpke_open(env_loaded, enc, ct, 'rfc9180')
    assert got == expect['symkey'], 'HPKE unwrap produced the wrong key'
    assert len(got) == 32
    print('hpke_open OK (32-byte key recovered from a stripped PEM)')

    # --- oracle ---------------------------------------------------------
    ok, root_key = C.verify_root(got, pr)
    assert ok, 'root-HMAC oracle REJECTED the correct key'
    print('verify_root OK (oracle PASS)')

    # the oracle must reject a wrong key - otherwise it proves nothing
    bad_ok, _ = C.verify_root(os.urandom(32), pr)
    assert not bad_ok, 'oracle accepted a wrong key'
    print('verify_root rejects a wrong key (negative control)')

    # --- root header ----------------------------------------------------
    rh = C._decrypt_root_header(root_key, pr['enc_root_hdr'])
    raw_size, cont_size = struct.unpack_from('<QQ', rh, 0)
    seg_size, spc = struct.unpack_from('<II', rh, 16)
    assert raw_size == expect['raw_size'], (raw_size, expect['raw_size'])
    assert (seg_size, spc) == (4096, 256)
    assert chr(rh[24]) == 'e'
    print('_decrypt_root_header OK (raw=%d seg=%d spc=%d comp=%r)' % (
        raw_size, seg_size, spc, chr(rh[24])))

    print('\nALL TESTS PASSED')


if __name__ == '__main__':
    main()
