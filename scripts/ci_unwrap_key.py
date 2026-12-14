"""CI entrypoint: unwrap the AEA FCS-wrapped symmetric key and emit it as hex.

This is the parameterized, path-free version of hpke_unwrap.py for use in
GitHub Actions.  It performs exactly the same construction:

    KEM  = DHKEM(P-256)            RFC 9180
    KDF  = HKDF-SHA256
    AEAD = AES-256-GCM
    mode = base (empty psk/info)

then confirms the derived key against the AEA root-header HMAC, which is a
perfect oracle: only the correct 32-byte content key produces a match.

Key material source, in order of precedence:
    1. --fcs-key-file PATH
    2. FCS_KEY_PEM environment variable
    3. fetched from the `com.apple.wkms.fcs-key-url` TLV inside the AEA itself

Nothing here is specific to a machine: no hardcoded working directories, no
assumed IPSW layout.  Exit status is 0 only when the root-HMAC oracle passes.

Usage:
    python ci_unwrap_key.py --aea rootfs.dmg.aea --out symkey.hex
    python ci_unwrap_key.py --aea rootfs.dmg.aea --print
"""
import argparse
import base64
import json
import os
import struct
import sys
import urllib.request

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# --------------------------------------------------------------------------
# RFC 5869 HKDF
# --------------------------------------------------------------------------
def hkdf_extract(salt, ikm):
    import hmac
    import hashlib
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, length):
    import hmac
    import hashlib
    out = b''
    t = b''
    i = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


# RFC 9180 S4: LabeledExtract/Expand embed an implicit suite_id.
KEM_ID_DHKEM_P256_SHA256 = 0x0010
KDF_ID_HKDF_SHA256 = 0x0001
AEAD_ID_AES256_GCM = 0x0002
SUITE_KEM = b'KEM' + struct.pack('>H', KEM_ID_DHKEM_P256_SHA256)
SUITE_HPKE = (b'HPKE' + struct.pack('>H', KEM_ID_DHKEM_P256_SHA256) +
              struct.pack('>H', KDF_ID_HKDF_SHA256) +
              struct.pack('>H', AEAD_ID_AES256_GCM))


def labeled_extract(salt, label, ikm, suite_id):
    return hkdf_extract(salt, b'HPKE-v1' + suite_id + label + ikm)


def labeled_expand(prk, label, info, length, suite_id):
    return hkdf_expand(prk, struct.pack('>H', length) + b'HPKE-v1' +
                       suite_id + label + info, length)


# --------------------------------------------------------------------------
# AEA prologue
# --------------------------------------------------------------------------
def parse_prologue(path, nbytes=1 << 16):
    with open(path, 'rb') as fh:
        hdr = fh.read(nbytes)

    if hdr[:4] != b'AEA1':
        raise SystemExit('bad magic: %r (not an AEA container)' % hdr[:4])

    profile = int.from_bytes(hdr[4:7], 'little')
    scrypt = hdr[7]
    adlen = struct.unpack('<I', hdr[8:12])[0]
    auth = hdr[12:12 + adlen]

    md = {}
    off = 0
    while off + 4 <= len(auth):
        ln = struct.unpack('<I', auth[off:off + 4])[0]
        if ln < 5 or off + ln > len(auth):
            break
        kv = auth[off + 4:off + ln]
        z = kv.find(b'\x00')
        if z < 0:
            break
        md[kv[:z].decode('latin1')] = kv[z + 1:]
        off += ln

    p = 12 + adlen
    sig_len = {0: 128, 2: 160, 4: 160}.get(profile, 0)
    pub_len = {0: 32, 3: 65, 4: 65}.get(profile, 0)
    p += sig_len + pub_len

    return dict(
        profile=profile, scrypt=scrypt, auth=auth, md=md,
        profile_bytes=hdr[4:7],
        main_salt=hdr[p:p + 32],
        root_hmac=hdr[p + 32:p + 64],
        enc_root_hdr=hdr[p + 64:p + 112],
        first_cluster_hmac=hdr[p + 112:p + 144],
    )


# --------------------------------------------------------------------------
# HPKE open (base mode)
# --------------------------------------------------------------------------
def hpke_open(priv_pem, enc, ct, variant='rfc9180'):
    priv = serialization.load_pem_private_key(priv_pem, password=None)
    if not isinstance(priv, ec.EllipticCurvePrivateKey):
        raise TypeError('FCS key is not an EC private key')
    if priv.curve.name != 'secp256r1':
        raise TypeError('FCS key curve is %s, expected secp256r1' % priv.curve.name)

    pkR = priv.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    pkE = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), enc)
    dh = priv.exchange(ec.ECDH(), pkE)

    eae_prk = labeled_extract(b'', b'eae_prk', dh, SUITE_KEM)
    shared_secret = labeled_expand(eae_prk, b'shared_secret', enc + pkR, 32, SUITE_KEM)

    psk_id_hash = labeled_extract(b'', b'psk_id_hash', b'', SUITE_HPKE)
    info_hash = labeled_extract(b'', b'info_hash', b'', SUITE_HPKE)
    if variant == 'rfc9180':
        ksc = b'\x00' + psk_id_hash + info_hash     # mode_base = 0x00
    else:
        ksc = psk_id_hash + info_hash               # pre-RFC draft

    secret = labeled_extract(shared_secret, b'secret', b'', SUITE_HPKE)
    key = labeled_expand(secret, b'key', ksc, 32, SUITE_HPKE)
    nonce = labeled_expand(secret, b'base_nonce', ksc, 12, SUITE_HPKE)
    return AESGCM(key).decrypt(nonce, ct, b'')


# --------------------------------------------------------------------------
# Root-header HMAC oracle
# --------------------------------------------------------------------------
def verify_root(symmetric_key, pr):
    import hmac
    main_key = HKDF(algorithm=hashes.SHA256(), length=32,
                    salt=pr['main_salt'],
                    info=b'AEA_AMK' + struct.pack(
                        '<I', pr['profile'] | (pr['scrypt'] << 24))
                    ).derive(symmetric_key)
    root_key = HKDF(algorithm=hashes.SHA256(), length=80,
                    salt=b'', info=b'AEA_RHEK').derive(main_key)

    ad = pr['first_cluster_hmac'] + pr['auth']
    msg = pr['enc_root_hdr'] + struct.pack('<Q', len(ad))
    calc = hmac.new(root_key[:32], ad + msg, hashlib.sha256).digest()
    return hmac.compare_digest(calc, pr['root_hmac']), root_key


import hashlib  # noqa: E402  (used by verify_root)


# --------------------------------------------------------------------------
# FCS key acquisition
# --------------------------------------------------------------------------
def fetch_url(url, timeout=30):
    req = urllib.request.Request(url, headers={
        'User-Agent': 'skip-research-ci/1.0',
        'Accept': '*/*',
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def load_fcs_key(args, pr):
    if args.fcs_key_file:
        with open(args.fcs_key_file, 'rb') as fh:
            pem = fh.read()
        print('FCS key: file %s (%d bytes)' % (args.fcs_key_file, len(pem)))
        return pem

    env = os.environ.get('FCS_KEY_PEM', '').strip()
    if env:
        pem = env.encode() if not env.startswith('-----') else env.encode()
        # allow the secret to carry literal "\n" sequences
        pem = pem.replace(b'\\n', b'\n')
        print('FCS key: from FCS_KEY_PEM secret (%d bytes)' % len(pem))
        return pem

    url = pr['md'].get('com.apple.wkms.fcs-key-url')
    if not url:
        raise SystemExit(
            'no FCS key available: AEA has no com.apple.wkms.fcs-key-url TLV '
            'and neither --fcs-key-file nor FCS_KEY_PEM was provided')
    url = url.decode('latin1').strip('\x00')
    print('FCS key: fetching %s' % url)
    try:
        return fetch_url(url)
    except Exception as exc:
        raise SystemExit(
            'failed to fetch FCS key from %s: %s\n'
            'If Apple blocks datacenter egress, set the FCS_KEY_PEM repository '
            'secret to the PEM that this URL serves.' % (url, exc))


# --------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description='Unwrap AEA FCS content key (CI)')
    ap.add_argument('--aea', required=True, help='path to the .dmg.aea container')
    ap.add_argument('--out', help='write the 32-byte key as hex to this file')
    ap.add_argument('--summary', default='aea_summary.json',
                    help='write a machine-readable summary (sizes, profile) here')
    ap.add_argument('--print', dest='do_print', action='store_true',
                    help='print the hex key to stdout')
    ap.add_argument('--fcs-key-file', help='path to the FCS private key PEM')
    args = ap.parse_args()

    if not os.path.exists(args.aea):
        raise SystemExit('AEA not found: %s' % args.aea)

    pr = parse_prologue(args.aea)
    print('profile=%d scrypt=%d auth_data=%d bytes, %d TLV keys' % (
        pr['profile'], pr['scrypt'], len(pr['auth']), len(pr['md'])))
    for k in sorted(pr['md']):
        print('   %s' % k)

    if 'com.apple.wkms.fcs-response' not in pr['md']:
        raise SystemExit('AEA has no com.apple.wkms.fcs-response TLV '
                         '(not profile-1 FCS-wrapped)')

    fcs = json.loads(pr['md']['com.apple.wkms.fcs-response'])
    enc = base64.b64decode(fcs['enc-request'])
    ct = base64.b64decode(fcs['wrapped-key'])
    print('enc-request=%dB wrapped-key=%dB' % (len(enc), len(ct)))

    pem = load_fcs_key(args, pr)

    got = None
    for variant in ('rfc9180', 'draft'):
        try:
            pt = hpke_open(pem, enc, ct, variant)
            print('HPKE[%s] OK' % variant)
            got = pt
            break
        except Exception as exc:
            print('HPKE[%s] failed: %s' % (variant, exc))
    if got is None:
        raise SystemExit('HPKE unwrap failed for every variant')
    if len(got) != 32:
        raise SystemExit('unexpected unwrapped length %d (want 32)' % len(got))

    ok, root_key = verify_root(got, pr)
    print('root-header HMAC oracle: %s' % ('PASS' if ok else 'FAIL'))
    if not ok:
        raise SystemExit('root header HMAC mismatch -- wrong FCS key or corrupt AEA')

    rh = _decrypt_root_header(root_key, pr['enc_root_hdr'])
    raw_size, cont_size = struct.unpack_from('<QQ', rh, 0)
    seg_size, spc = struct.unpack_from('<II', rh, 16)
    print('root header: raw=%d container=%d seg=%d spc=%d comp=%r' % (
        raw_size, cont_size, seg_size, spc, chr(rh[24])))

    hexkey = got.hex()
    if args.out:
        with open(args.out, 'w') as fh:
            fh.write(hexkey + '\n')
        print('wrote %s' % args.out)
    if args.do_print or not args.out:
        print(hexkey)

    # machine-readable summary for the workflow
    summary = dict(symkey=hexkey, raw_size=raw_size, container_size=cont_size,
                   seg_size=seg_size, segs_per_cluster=spc, profile=pr['profile'])
    with open(args.summary, 'w') as fh:
        json.dump(summary, fh, indent=2)
    print('wrote %s' % args.summary)


def _decrypt_root_header(root_key, enc_root_hdr):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    dec = Cipher(algorithms.AES(root_key[32:64]),
                 modes.CTR(root_key[64:80])).decryptor()
    return dec.update(enc_root_hdr) + dec.finalize()


if __name__ == '__main__':
    main()
