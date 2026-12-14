"""Decrypt an AEA (Apple Encrypted Archive) profile-1 container to a raw DMG.

Construction reference: GavBog/aea-tools (crypto.rs / prologue.rs / root_header.rs /
cluster_header.rs / segment_info.rs / reader.rs), cross-checked against RFC 9180
for the HPKE unwrap in hpke_unwrap.py.

  prologue : AEA1 | profile(3) | scrypt(1) | adlen(4) | auth_data
             | salt(32) | root_hmac(32) | enc_root_header(48) | first_cluster_hmac(32)
  amk  = HKDF(salt=salt, ikm=symkey, info="AEA_AMK"||profile_le32)          -> 32
  rhek = HKDF(salt="", ikm=amk, info="AEA_RHEK")                            -> 80
  root header: HMAC_AD(rhek[0:32], enc_hdr, ad=first_cluster_hmac||auth) == root_hmac
               AES-256-CTR(rhek[32:64], rhek[64:80])
  ck   = HKDF(salt="", ikm=amk, info="AEA_CK"||cluster_idx_le)              -> 32
  chek = HKDF(salt="", ikm=ck,  info="AEA_CHEK")                            -> 80
  sk   = HKDF(salt="", ikm=ck,  info="AEA_SK"||segment_idx_le)              -> 80
  HMAC_AD(key, data, ad) = HMAC-SHA256(key, ad || data || u64le(len(ad)))
  segment: HMAC_AD(sk[0:32], ct, ad="") == segment_hmac
           AES-256-CTR(sk[32:64], sk[64:80])
           if data starts with b"bvx" -> lzfse decompress
           verify len == decompressed_size and sha256 == checksum
"""
import argparse
import hashlib
import hmac
import math
import os
import struct
import sys
import time

import lzfse
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
BASE = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'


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


def hmac_ad(key, data, ad):
    return hmac.new(key, ad + data + struct.pack('<Q', len(ad)), hashlib.sha256).digest()


def aes_ctr(key, iv, data):
    dec = Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor()
    return dec.update(data) + dec.finalize()


def parse_prologue(fh):
    hdr = fh.read(1 << 16)
    if hdr[:4] != b'AEA1':
        raise SystemExit('bad magic: %r' % hdr[:4])
    profile = int.from_bytes(hdr[4:7], 'little')
    scrypt = hdr[7]
    adlen = struct.unpack('<I', hdr[8:12])[0]
    auth = hdr[12:12 + adlen]
    p = 12 + adlen
    # profiles 0/2/4 carry a signature, 0/3/4 carry embedded key material
    sig_len = {0: 128, 2: 160, 4: 160}.get(profile, 0)
    pub_len = {0: 32, 3: 65, 4: 65}.get(profile, 0)
    p += sig_len + pub_len
    salt = hdr[p:p + 32]
    root_hmac = hdr[p + 32:p + 64]
    enc_root = hdr[p + 64:p + 112]
    first_cluster_hmac = hdr[p + 112:p + 144]
    prologue_len = p + 144
    return dict(profile=profile, scrypt=scrypt, auth=auth, salt=salt,
                root_hmac=root_hmac, enc_root=enc_root,
                first_cluster_hmac=first_cluster_hmac, prologue_len=prologue_len,
                profile_bytes=hdr[4:7])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('aea')
    ap.add_argument('out')
    ap.add_argument('--key', required=True, help='hex 32-byte symmetric key')
    ap.add_argument('--clusters', type=int, default=0, help='stop after N clusters (0 = all)')
    args = ap.parse_args()

    symkey = bytes.fromhex(args.key)
    aea_size = os.path.getsize(args.aea)
    t0 = time.time()

    with open(args.aea, 'rb') as fh, open(args.out, 'wb') as out:
        pr = parse_prologue(fh)
        print('profile=%d scrypt=%d auth=%d prologue=%d' % (
            pr['profile'], pr['scrypt'], len(pr['auth']), pr['prologue_len']))

        amk = hkdf_expand(hkdf_extract(pr['salt'], symkey),
                          b'AEA_AMK' + pr['profile_bytes'] + b'\x00', 32)
        rhek = hkdf_expand(hkdf_extract(b'', amk), b'AEA_RHEK', 80)

        # root header: HMAC_AD over ad = first_cluster_hmac || auth_data
        ad = pr['first_cluster_hmac'] + pr['auth']
        calc = hmac_ad(rhek[:32], pr['enc_root'], ad)
        if not hmac.compare_digest(calc, pr['root_hmac']):
            raise SystemExit('root header HMAC mismatch')
        rh = aes_ctr(rhek[32:64], rhek[64:80], pr['enc_root'])
        raw_size, cont_size = struct.unpack_from('<QQ', rh, 0)
        seg_size, spc = struct.unpack_from('<II', rh, 16)
        comp, csum = rh[24], rh[25]
        print('root HMAC OK: raw=%d container=%d seg=%d spc=%d comp=%r csum=%d' % (
            raw_size, cont_size, seg_size, spc, chr(comp), csum))

        cluster_bytes = seg_size * spc
        # container_size is the on-disk (compressed) size; the cluster count must
        # come from the decompressed size, since each cluster expands to seg*spc.
        n_clusters = math.ceil(raw_size / cluster_bytes) + 4
        print('clusters: %d (decompressed %d B each)' % (n_clusters, cluster_bytes))

        pos = pr['prologue_len']
        expected_hmac = pr['first_cluster_hmac']
        written = 0
        fh.seek(0, 2)
        file_end = fh.tell()

        for ci in range(n_clusters):
            if args.clusters and ci >= args.clusters:
                break
            ck = hkdf_expand(hkdf_extract(b'', amk), b'AEA_CK' + struct.pack('<I', ci), 32)
            chek = hkdf_expand(hkdf_extract(b'', ck), b'AEA_CHEK', 80)

            fh.seek(pos)
            enc_seginfo = fh.read(40 * spc)
            next_hmac = fh.read(32)
            seg_hmacs = fh.read(32 * spc)
            if len(enc_seginfo) < 40 * spc or len(next_hmac) < 32 or len(seg_hmacs) < 32 * spc:
                print('EOF at cluster %d header (pos=%d) - stopping' % (ci, pos))
                break

            ad_ci = next_hmac + seg_hmacs
            calc = hmac_ad(chek[:32], enc_seginfo, ad_ci)
            if not hmac.compare_digest(calc, expected_hmac):
                raise SystemExit('cluster %d header HMAC mismatch' % ci)
            plain = aes_ctr(chek[32:64], chek[64:80], enc_seginfo)

            infos = []
            for si in range(spc):
                off = si * 40
                dsz, csz = struct.unpack_from('<II', plain, off)
                infos.append((dsz, csz, plain[off + 8:off + 40]))

            header_len = 40 * spc + 32 + 32 * spc
            data_start = pos + header_len
            s = data_start
            for si, (dsz, csz, checksum) in enumerate(infos):
                if s + csz > file_end:
                    print('EOF in cluster %d seg %d - stopping' % (ci, si))
                    raise SystemExit('truncated: wrote %d of %d' % (written, raw_size))
                fh.seek(s)
                ct = fh.read(csz)
                sk = hkdf_expand(hkdf_extract(b'', ck), b'AEA_SK' + struct.pack('<I', si), 80)
                calc = hmac_ad(sk[:32], ct, b'')
                if not hmac.compare_digest(calc, seg_hmacs[si * 32:(si + 1) * 32]):
                    raise SystemExit('cluster %d segment %d HMAC mismatch' % (ci, si))
                pt = aes_ctr(sk[32:64], sk[64:80], ct)

                if pt[:3] == b'bvx':
                    try:
                        dec = lzfse.decompress(pt)
                    except Exception:
                        dec = pt
                    if len(dec) != dsz:
                        dec = pt                     # stored raw despite bvx magic
                else:
                    dec = pt

                if len(dec) != dsz:
                    raise SystemExit('cluster %d segment %d size mismatch: %d != %d' % (
                        ci, si, len(dec), dsz))
                if hashlib.sha256(dec).digest() != checksum:
                    raise SystemExit('cluster %d segment %d sha256 mismatch' % (ci, si))
                out.write(dec)
                written += len(dec)
                s += csz
                if written >= raw_size:
                    break
            if written >= raw_size:
                break

            pos = s
            expected_hmac = next_hmac
            if (ci + 1) % 4 == 0 or ci == n_clusters - 1:
                el = time.time() - t0
                rate = written / el / 1e6 if el else 0
                print('cluster %3d/%d  written=%d/%d (%.1f%%) %.1f MB/s  %.0fs' % (
                    ci + 1, n_clusters, written, raw_size,
                    100.0 * written / raw_size, rate, el))
                sys.stdout.flush()

        print('DONE: wrote %d bytes (expected %d) in %.1fs' % (
            written, raw_size, time.time() - t0))
        if written != raw_size:
            raise SystemExit('size mismatch')


if __name__ == '__main__':
    main()
