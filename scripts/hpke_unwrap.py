"""HPKE (RFC 9180) unwrap of the AEA FCS-wrapped symmetric key.

Construction (matches blacktop/ipsw pkg/aea/aea.go DecryptFCS):
  KEM  = DHKEM(P-256)
  KDF  = HKDF-SHA256
  AEAD = AES-256-GCM
  mode = base (psk empty, info empty)
  enc  = 65-byte ephemeral public key (com.apple.wkms.fcs-response.enc-request)
  ct   = wrapped-key (48B = 32B key + 16B tag)

Then verifies the derived key against the AEA root-header HMAC (perfect oracle):
  main_key    = HKDF-SHA256(symkey, salt=main_salt, info="AEA_AMK"+u32le(profile), 32)
  root_key    = HKDF-SHA256(main_key, salt="", info="AEA_RHEK", 80)
  root_hmac   = HMAC-SHA256(root_key[0:32],
                            first_cluster_hmac || auth_data || enc_root_hdr || u64le(32+len(auth)))
"""
import base64
import hashlib
import hmac
import json
import os
import struct
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
BASE = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'
OUT = os.path.join(WD, 'analysis')


# ---------- HKDF primitives (RFC 5869 / RFC 9180 labeled variants) ----------
def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, length):
    out = b''
    t = b''
    i = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


# RFC 9180 §4: LabeledExtract/Expand include an implicit suite_id.
#   inside DHKEM:  suite_id = "KEM" || I2OSP(kem_id, 2)
#   in key sched.: suite_id = "HPKE" || I2OSP(kem_id,2) || I2OSP(kdf_id,2) || I2OSP(aead_id,2)
KEM_ID_DHKEM_P256_SHA256 = 0x0010
KDF_ID_HKDF_SHA256 = 0x0001
AEAD_ID_AES256_GCM = 0x0002
SUITE_KEM = b'KEM' + struct.pack('>H', KEM_ID_DHKEM_P256_SHA256)
SUITE_HPKE = (b'HPKE' + struct.pack('>H', KEM_ID_DHKEM_P256_SHA256) +
              struct.pack('>H', KDF_ID_HKDF_SHA256) + struct.pack('>H', AEAD_ID_AES256_GCM))


def labeled_extract(salt, label, ikm, suite_id):
    return hkdf_extract(salt, b'HPKE-v1' + suite_id + label + ikm)


def labeled_expand(prk, label, info, length, suite_id):
    return hkdf_expand(prk, struct.pack('>H', length) + b'HPKE-v1' + suite_id + label + info, length)


# ---------- AEA header / TLV parsing ----------
def parse_aea(path, nbytes=1 << 16):
    fh = open(path, 'rb')
    hdr = fh.read(nbytes)
    magic = hdr[:4]
    profile = int.from_bytes(hdr[4:7], 'little')
    scrypt = hdr[7]
    adlen = struct.unpack('<I', hdr[8:12])[0]
    auth = hdr[12:12 + adlen]
    # TLV key-value pairs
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
    # prologue after auth data
    p = 12 + adlen
    sig_len = {0: 128, 2: 160, 4: 160}.get(profile, 0)
    pub_len = {0: 32, 3: 65, 4: 65}.get(profile, 0)
    p += sig_len + pub_len
    main_salt = hdr[p:p + 32]
    root_hmac = hdr[p + 32:p + 64]
    enc_root_hdr = hdr[p + 64:p + 112]
    first_cluster_hmac = hdr[p + 112:p + 144]
    clusters_off = p + 144
    fh.close()
    return dict(magic=magic, profile=profile, scrypt=scrypt, adlen=adlen, auth=auth,
                md=md, main_salt=main_salt, root_hmac=root_hmac,
                enc_root_hdr=enc_root_hdr, first_cluster_hmac=first_cluster_hmac,
                clusters_off=clusters_off, hdr=hdr)


# ---------- HPKE open ----------
def hpke_open(priv_pem, enc, ct, variant='rfc9180'):
    priv = serialization.load_pem_private_key(priv_pem, password=None)
    if not isinstance(priv, ec.EllipticCurvePrivateKey):
        raise TypeError('not an EC key')
    d = priv.private_numbers().private_value.to_bytes(32, 'big')
    pkR = priv.public_key().public_bytes(serialization.Encoding.X962,
                                         serialization.PublicFormat.UncompressedPoint)
    pkE = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), enc)
    dh = priv.exchange(ec.ECDH(), pkE)                    # 32-byte x-coordinate

    eae_prk = labeled_extract(b'', b'eae_prk', dh, SUITE_KEM)
    kem_context = enc + pkR
    shared_secret = labeled_expand(eae_prk, b'shared_secret', kem_context, 32, SUITE_KEM)

    psk_id_hash = labeled_extract(b'', b'psk_id_hash', b'', SUITE_HPKE)
    info_hash = labeled_extract(b'', b'info_hash', b'', SUITE_HPKE)
    if variant == 'rfc9180':
        ksc = b'\x00' + psk_id_hash + info_hash          # mode_base = 0x00
    else:                                                # older draft: no mode id
        ksc = psk_id_hash + info_hash
    # RFC 9180 §5.1: secret = LabeledExtract(shared_secret, "secret", psk);
    # psk is empty in base mode. (ksc binds via the expands below.)
    secret = labeled_extract(shared_secret, b'secret', b'', SUITE_HPKE)
    key = labeled_expand(secret, b'key', ksc, 32, SUITE_HPKE)
    nonce = labeled_expand(secret, b'base_nonce', ksc, 12, SUITE_HPKE)
    return AESGCM(key).decrypt(nonce, ct, b''), shared_secret


# ---------- AEA root-header verification (the oracle) ----------
def verify_root(symmetric_key, info):
    main_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=info['main_salt'],
                    info=b'AEA_AMK' + struct.pack('<I', info['profile'] | (info['scrypt'] << 24))
                    ).derive(symmetric_key)
    root_key = HKDF(algorithm=hashes.SHA256(), length=80, salt=b'',
                    info=b'AEA_RHEK').derive(main_key)
    mac_key = root_key[:32]
    salt = info['first_cluster_hmac'] + info['auth']
    msg = info['enc_root_hdr'] + struct.pack('<Q', len(salt))
    calc = hmac.new(mac_key, salt + msg, hashlib.sha256).digest()
    ok = hmac.compare_digest(calc, info['root_hmac'])
    return ok, main_key, root_key


def main():
    priv_pem = open(os.path.join(OUT, 'fcs_key.pem'), 'rb').read()
    targets = [
        os.path.join(BASE, '141-10105-224.dmg.aea'),
        os.path.join(BASE, '141-08646-234.dmg.aea'),
    ]
    results = {}
    for path in targets:
        if not os.path.exists(path):
            print('MISSING', path)
            continue
        print('\n' + '=' * 72)
        print(os.path.basename(path), os.path.getsize(path), 'bytes')
        print('=' * 72)
        info = parse_aea(path)
        print('profile=%d scrypt=%d auth_data=%d bytes, %d TLV keys' % (
            info['profile'], info['scrypt'], info['adlen'], len(info['md'])))
        for k, v in info['md'].items():
            print('   %-34s %s' % (k, (v[:80] + (b'...' if len(v) > 80 else b'')).decode('latin1')))

        fcs = json.loads(info['md']['com.apple.wkms.fcs-response'])
        enc = base64.b64decode(fcs['enc-request'])
        ct = base64.b64decode(fcs['wrapped-key'])
        print('enc=%dB ct=%dB' % (len(enc), len(ct)))

        got = None
        for variant in ('rfc9180', 'draft'):
            try:
                pt, ss = hpke_open(priv_pem, enc, ct, variant)
                print('HPKE[%s] OK: shared=%s' % (variant, ss.hex()))
                got = pt
                break
            except Exception as e:
                print('HPKE[%s] failed: %s' % (variant, e))
        if got is None:
            results[path] = None
            continue
        print('unwrapped %d bytes: %s' % (len(got), got.hex()))
        open(os.path.join(OUT, os.path.basename(path) + '.symkey'), 'wb').write(got)

        ok, main_key, root_key = verify_root(got, info)
        print('root-header HMAC verify: %s' % ('PASS' if ok else 'FAIL'))
        if ok:
            # decrypt root header with AES-CTR
            c = Cipher(algorithms.AES(root_key[32:64]), modes.CTR(root_key[64:80]))
            dec = c.decryptor()
            rh = dec.update(info['enc_root_hdr']) + dec.finalize()
            file_size, enc_size = struct.unpack_from('<QQ', rh, 0)
            seg_size, segs_per_cl = struct.unpack_from('<II', rh, 16)
            comp, csum = rh[24], rh[25]
            print('root header: file_size=%d enc_size=%d seg_size=%d segs/cluster=%d '
                  'comp=%r(%s) checksum=%d' % (
                      file_size, enc_size, seg_size, segs_per_cl,
                      chr(comp) if 32 <= comp < 127 else comp, chr(comp), csum))
            results[path] = dict(symmetric_key=got, main_key=main_key, root_key=root_key,
                                 root_header=rh, file_size=file_size, enc_size=enc_size,
                                 seg_size=seg_size, segs_per_cl=segs_per_cl,
                                 comp=comp, csum=csum, clusters_off=info['clusters_off'],
                                 first_cluster_hmac=info['first_cluster_hmac'])
        else:
            results[path] = None

    # save whatever passed
    import pickle
    with open(os.path.join(OUT, 'aea_keys.pkl'), 'wb') as f:
        pickle.dump(results, f)
    print('\nsaved aea_keys.pkl')


if __name__ == '__main__':
    main()
