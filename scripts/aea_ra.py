"""Random-access reader over an AEA (Apple Encrypted Archive) profile-1 container.

Lets dissect.apfs open the decrypted rootfs WITHOUT materialising 9.8 GB on disk:
only the cluster/segment covering a requested offset is decrypted (LRU cached).

Usage:
  python aea_ra.py test                     # sanity: read APFS superblock
  python aea_ra.py extract <path> <out>     # extract one file from the volume
  python aea_ra.py info                     # root header / layout

As a library:
  from aea_ra import open_rootfs
  fh = open_rootfs()            # io.RawIOBase, seekable/readable
  apfs = APFS(fh)
"""
import io
import math
import os
import sys
import time
from collections import OrderedDict

import lzfse
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

WD = r'C:\Users\Xe0n0\Downloads\Compressed\skip reaserch'
BASE = r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore'
AEA = os.path.join(BASE, '141-10105-224.dmg.aea')
SYMKEY = os.path.join(WD, 'analysis', '141-10105-224.dmg.aea.symkey')


def hkdf_extract(salt, ikm):
    import hashlib
    import hmac
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, length):
    import hashlib
    import hmac
    out = b''
    t = b''
    i = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def hmac_ad(key, data, ad):
    import hashlib
    import hmac
    import struct
    return hmac.new(key, ad + data + struct.pack('<Q', len(ad)), hashlib.sha256).digest()


def aes_ctr(key, iv, data):
    dec = Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor()
    return dec.update(data) + dec.finalize()


def parse_prologue(fh):
    fh.seek(0)
    hdr = fh.read(1 << 16)
    if hdr[:4] != b'AEA1':
        raise SystemExit('bad magic: %r' % hdr[:4])
    profile = int.from_bytes(hdr[4:7], 'little')
    adlen = int.from_bytes(hdr[8:12], 'little')
    auth = hdr[12:12 + adlen]
    p = 12 + adlen
    sig_len = {0: 128, 2: 160, 4: 160}.get(profile, 0)
    pub_len = {0: 32, 3: 65, 4: 65}.get(profile, 0)
    p += sig_len + pub_len
    salt = hdr[p:p + 32]
    root_hmac = hdr[p + 32:p + 64]
    enc_root = hdr[p + 64:p + 112]
    first_cluster_hmac = hdr[p + 112:p + 144]
    return dict(profile=profile, auth=auth, salt=salt, root_hmac=root_hmac,
                enc_root=enc_root, first_cluster_hmac=first_cluster_hmac,
                prologue_len=p + 144, profile_bytes=hdr[4:7])


class AeaRandomAccess(io.RawIOBase):
    """Seekable/ readable view of the decrypted AEA payload."""

    def __init__(self, aea_path=AEA, key_path=SYMKEY, cache_segments=48,
                 verify_headers=True):
        self.fh = open(aea_path, 'rb')
        self.size_on_disk = os.path.getsize(aea_path)
        symkey = open(key_path, 'rb').read()
        if len(symkey) == 32:
            pass
        else:
            symkey = bytes.fromhex(symkey.decode().strip())

        pr = parse_prologue(self.fh)
        self.pr = pr
        amk = hkdf_expand(hkdf_extract(pr['salt'], symkey),
                          b'AEA_AMK' + pr['profile_bytes'] + b'\x00', 32)
        self.amk = amk
        rhek = hkdf_expand(hkdf_extract(b'', amk), b'AEA_RHEK', 80)

        ad = pr['first_cluster_hmac'] + pr['auth']
        calc = hmac_ad(rhek[:32], pr['enc_root'], ad)
        if not calc == pr['root_hmac']:
            raise SystemExit('root header HMAC mismatch')
        rh = aes_ctr(rhek[32:64], rhek[64:80], pr['enc_root'])
        self.raw_size = int.from_bytes(rh[0:8], 'little')
        self.cont_size = int.from_bytes(rh[8:16], 'little')
        self.seg_size = int.from_bytes(rh[16:20], 'little')
        self.spc = int.from_bytes(rh[20:24], 'little')
        self.comp = rh[24]
        self.csum = rh[25]
        self.cluster_bytes = self.seg_size * self.spc
        self.n_clusters = math.ceil(self.raw_size / self.cluster_bytes) + 4

        # index of every cluster: (file_pos, [ (dsz, csz, checksum) ... ])
        self.index = []
        pos = pr['prologue_len']
        expected = pr['first_cluster_hmac']
        covered = 0
        t0 = time.time()
        for ci in range(self.n_clusters):
            ck = hkdf_expand(hkdf_extract(b'', amk), b'AEA_CK' + ci.to_bytes(4, 'little'), 32)
            chek = hkdf_expand(hkdf_extract(b'', ck), b'AEA_CHEK', 80)
            self.fh.seek(pos)
            enc_seginfo = self.fh.read(40 * self.spc)
            next_hmac = self.fh.read(32)
            seg_hmacs = self.fh.read(32 * self.spc)
            if len(enc_seginfo) < 40 * self.spc or len(next_hmac) < 32:
                break
            ad_ci = next_hmac + seg_hmacs
            if verify_headers:
                calc = hmac_ad(chek[:32], enc_seginfo, ad_ci)
                if calc != expected:
                    if covered >= self.raw_size:
                        break          # trailing padding clusters, no more data
                    raise SystemExit('cluster %d header HMAC mismatch' % ci)
            plain = aes_ctr(chek[32:64], chek[64:80], enc_seginfo)
            infos = []
            for si in range(self.spc):
                off = si * 40
                dsz = int.from_bytes(plain[off:off + 4], 'little')
                csz = int.from_bytes(plain[off + 4:off + 8], 'little')
                infos.append((dsz, csz, plain[off + 8:off + 40]))
            header_len = 40 * self.spc + 32 + 32 * self.spc
            data_start = pos + header_len
            self.index.append((data_start, infos))
            covered += sum(i[0] for i in infos)
            if covered >= self.raw_size:
                break
            total = sum(i[1] for i in infos)
            if data_start + total > self.size_on_disk:
                break
            pos = data_start + total
            expected = next_hmac
            if ci % 8 == 0:
                print('  indexed cluster %d (pos=%d) %.1fs' % (ci, data_start, time.time() - t0))
        self.n_indexed = len(self.index)
        self._cache = OrderedDict()      # (ci, si) -> plaintext bytes
        self.cache_segments = cache_segments
        self._ck_cache = {}
        print('AEA index: %d clusters, raw=%d seg=%d spc=%d cluster_bytes=%d (%.1fs)' % (
            self.n_indexed, self.raw_size, self.seg_size, self.spc,
            self.cluster_bytes, time.time() - t0))

    # ---- segment plumbing -------------------------------------------------
    def _ck(self, ci):
        if ci not in self._ck_cache:
            self._ck_cache[ci] = hkdf_expand(
                hkdf_extract(b'', self.amk), b'AEA_CK' + ci.to_bytes(4, 'little'), 32)
        return self._ck_cache[ci]

    def _seg_plain(self, ci, si):
        key = (ci, si)
        if key in self._cache:
            self._cache.move_to_end(key)
            return self._cache[key]
        data_start, infos = self.index[ci]
        dsz, csz, checksum = infos[si]
        s = data_start + sum(i[1] for i in infos[:si])
        self.fh.seek(s)
        ct = self.fh.read(csz)
        ck = self._ck(ci)
        sk = hkdf_expand(hkdf_extract(b'', ck), b'AEA_SK' + si.to_bytes(4, 'little'), 80)
        pt = aes_ctr(sk[32:64], sk[64:80], ct)
        if pt[:3] == b'bvx':
            try:
                dec = lzfse.decompress(pt)
            except Exception:
                dec = pt
            if len(dec) != dsz:
                dec = pt
        else:
            dec = pt
        if len(dec) != dsz:
            raise IOError('segment %d/%d size mismatch' % (ci, si))
        self._cache[key] = dec
        while len(self._cache) > self.cache_segments:
            self._cache.popitem(last=False)
        return dec

    # ---- RawIOBase --------------------------------------------------------
    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return getattr(self, '_pos', 0)

    def seek(self, offset, whence=io.SEEK_SET):
        if whence == io.SEEK_SET:
            self._pos = offset
        elif whence == io.SEEK_CUR:
            self._pos = getattr(self, '_pos', 0) + offset
        elif whence == io.SEEK_END:
            self._pos = self.raw_size + offset
        return self._pos

    def readinto(self, b):
        pos = getattr(self, '_pos', 0)
        if pos >= self.raw_size:
            return 0
        want = min(len(b), self.raw_size - pos)
        if want <= 0:
            return 0
        out = memoryview(b)[:want]
        done = 0
        while done < want:
            off = pos + done
            ci = off // self.cluster_bytes
            if ci >= self.n_indexed:
                break
            si = (off % self.cluster_bytes) // self.seg_size
            seg = self._seg_plain(ci, si)
            seg_off = off % self.seg_size
            take = min(len(seg) - seg_off, want - done)
            if take <= 0:
                break
            out[done:done + take] = seg[seg_off:seg_off + take]
            done += take
        self._pos = pos + done
        return done

    def readall(self):
        chunks = []
        while True:
            b = self.read(1 << 20)
            if not b:
                break
            chunks.append(b)
        return b''.join(chunks)


def open_rootfs():
    return AeaRandomAccess()


if __name__ == '__main__':
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'info'
    if cmd == 'info':
        r = AeaRandomAccess()
        print('raw_size=%d clusters=%d' % (r.raw_size, r.n_indexed))
    elif cmd == 'test':
        r = AeaRandomAccess()
        r.seek(0x20)
        print('superblock magic:', r.read(4))
    elif cmd == 'extract':
        from dissect.apfs import APFS
        path = sys.argv[2]
        out = sys.argv[3]
        r = AeaRandomAccess()
        apfs = APFS(r)
        for vol in apfs.volumes:
            node = vol.root
            parts = [p for p in path.split('/') if p]
            ok = True
            for p in parts:
                try:
                    de = node.get(p)
                    node = de.inode
                except Exception as e:
                    ok = False
                    break
            if not ok:
                continue
            st = node.open()
            n = 0
            with open(out, 'wb') as f:
                while True:
                    c = st.read(1 << 20)
                    if not c:
                        break
                    f.write(c)
                    n += len(c)
            print('extracted %s -> %s (%d bytes)' % (path, out, n))
            break
        else:
            print('not found:', path)
