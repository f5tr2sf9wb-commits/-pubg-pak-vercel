# lib/pak_core.py
"""
Tencent PAK crypto + parser, serverless-safe.

Original capabilities preserved:
  - ZUC keystream / RSA extract / SIMPLE1 / SIMPLE2 / SM4 (all variants)
  - ZLIB / ZSTD / ZSTD-dict compression
  - SM4 block permutation

Game-patch additions:
  - unlock_pak()       -> strip encryption from a whole PAK
  - create_clean_pak() -> build fresh unencrypted PAK from a file dict
  - inject_files_pak() -> replace/add files (keeps original encryption)
  - auto_patch_pak()   -> apply ALL.txt + index.txt + modskin.txt hex swaps
"""
import struct, zlib, math, re, copy as _cp
from pathlib import PurePath
from functools import lru_cache
from typing import Dict, List, Optional, Tuple
import itertools as it

try:
    import gmalg
except ImportError:
    gmalg = None

from Crypto.Cipher import AES
from Crypto.Cipher.AES import MODE_CBC
from Crypto.Hash import SHA1
from Crypto.Util.Padding import unpad

try:
    from zstandard import (
        ZstdDecompressor, ZstdCompressionDict,
        DICT_TYPE_AUTO, ZstdCompressor,
    )
except ImportError:
    ZstdDecompressor = ZstdCompressionDict = ZstdCompressor = None
    DICT_TYPE_AUTO = None

# ───────────────────────────────────────────────────────── constants
ZUC_KEY = bytes.fromhex('01010101010101010101010101010101')
ZUC_IV  = bytes.fromhex('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF')

RSA_MOD_1 = bytes.fromhex(
    'CBE8B9F2504050EF9831B719E9A6249A6D238505ADE909BDE78C180DED6072A0'
    'C3347B8AF4780E1F212D952D82D4BF7F233C1ECA499E1F9D9A85B4FAD759F54B'
    'ABC1666C5DE411EA9E4B2374425DD6C6F54333BBC8F2610FE6063E4D0D6C21A6'
    '71A8F7C3740555E5DC06D4E1691C456DB4116C0C012BF7B206E8311AAAEC6899'
    '52BF804EF638F09D5822B4117B114208F14DEB459E80CB770E5B0D7978E21F5E'
    '6CED4999D3583108221A7AB28B960277ADB5690A332784019D9C195BE4EA9EA0'
    'A09459010F236465DE0D59C3EF7324E954E1118D93EE19F299760C2CDB963CE8'
    '7973EA5ECC9BBE81C27D4C7C8572AC07E9BCEAC9BD72AB7A56A3C0AD736ABCE4')

RSA_MOD_2 = bytes.fromhex(
    '7F58E8A39A4DA4E87357DDD650EAA16D3B5CE95B213D1030A662566444796A78'
    'A84AE9AC3DBFFDE7F41094896696835DAF13B89E6EC2B84963B1B1BAF7151DA2'
    '45C3FBFAE2A6AE18B2684D03F9229DE2C91440F2A3A3BCDE1E5680C16722A880'
    '39C73560D5D43F4B6562C2EEA5B1D926D86B51108A2643C70FB74D6442CE3A08'
    '339B8FD8F660AE88129B7AB8C46F2FA58124485CCCB1E987B05A6DA65A01858E'
    'D3F89905449AE42BB07290FCB9994BF22E26610BCABB9804783A3B9587917F3D'
    '97316EDDA15C5E13F79066407B55A93B291B68A4AC42A98D6E35FED84B14A792'
    'D154E62028DDAD20FC301951E5924BE9AD62FB719DD94CC30CAB871BEC4377A8')

SIMPLE1_DECRYPT_KEY = 121
SIMPLE2_DECRYPT_KEY = bytes.fromhex('E55B4ED1')

SM4_SECRET_4 = 'eb691efea914241317a8'
SM4_SECRET_2 = 'Q0hVTKey$as*1ZFlQCiA'
SM4_SECRET_NEW = [
    'xG2qW5lP7lV2iN5fN5pG','xT1cJ6dL5wC0kK1rB4dK','qC4jS5bZ6fL5xE6nD4zA',
    'gD4jQ2aL3bS3lC3xT0iW','xU1yQ8wE9zY3gZ3bT5aE','uQ3cO2dX7xY4xU7gH7iS',
    'gW1fR0jK6wQ4oN0oK1kZ','aJ4pV7iZ7pU4wP2aC2cZ','cX6jT3cM2oT3vK0kJ1qN',
    'iT2vS0cS6yT6cZ1sE1lO','hM1pH9iY8wM9hT4lN5uJ','kG6bC8jK0fL0dE4sH4mL',
    'dB6lB3vE0eZ8wM8rI0aC','tP7sP7nI9rA2vQ4cV5yQ','aT0cL1yN4pT3sZ7eM2vY',
    'uV6fU8fC9zN3mP5dH8mN','rT6aQ6oZ1yM0gO5tO1aN','jU5bH7lQ0fM9hK2kI0oF',
    'iQ0eM0mJ7uT0kV6kL5zY','rG0lR2rZ5vM6mW5lM1rR','wD2rP3lP9xF4mE1eC5jS',
    'fO3kW1fE6eD0pU1kY7xK','nE1jQ6qK5tW7rM8iD5vV',
]

EM_SIMPLE1, EM_SIMPLE2 = 1, 16
EM_SM4_2,   EM_SM4_4   = 2, 4
EM_SM4_NEW_BASE = 31
EM_SM4_NEW_MASK = ~EM_SM4_NEW_BASE
EM_UNKNOWN_17   = 17

CM_NONE, CM_ZLIB, CM_ZSTD, CM_ZSTD_DICT = 0, 1, 6, 8
CM_MASK = 15

BLOCK_SIZE = 65536

# ───────────────────────────────────────────────────────── SM4
class SM4:
    _S_BOX = bytes([
        52,102,37,116,137,120,228,169,90,65,188,122,214,22,33,35,77,97,218,148,
        155,223,19,60,105,58,49,10,95,215,153,149,241,174,114,61,7,96,36,182,
        152,238,196,162,45,136,221,141,4,234,187,17,202,62,93,161,246,63,176,
        151,128,71,43,166,230,247,217,177,89,192,124,190,84,40,183,126,79,248,
        67,110,160,80,14,245,144,184,251,163,123,98,25,70,3,42,185,143,159,119,
        180,91,131,135,8,235,226,30,66,240,15,232,113,106,117,173,85,31,181,171,
        51,250,127,21,189,133,216,6,104,179,82,48,72,11,0,237,239,178,87,142,231,
        108,213,229,46,83,130,5,249,129,244,86,191,140,75,227,219,74,145,76,44,
        211,64,41,78,32,20,54,121,9,111,209,55,224,57,12,138,146,56,18,53,109,
        225,253,147,154,23,212,201,156,107,132,38,157,175,118,193,158,208,150,
        197,203,233,115,73,210,205,100,195,199,1,125,243,172,252,222,164,68,50,
        27,194,186,28,2,198,39,69,139,242,24,167,16,81,29,200,207,99,255,47,13,
        88,206,101,165,220,26,59,134,254,34,92,168,94,103,170,236,112,204])
    _FK = [1184304796, 1270900830, 1493524870, 3164752158]
    _CK = [964907,973793155,2654690407,2916866751,2071233739,1226140771,
           3348805095,2045549823,388349611,800627875,612403927,3721562911,
           1195432523,3150178931,612053223,2445162591,67183755,1174197155,
           1393249511,3331183455,3822152747,1332317203,1804781383,1990130463,
           1282653851,3376591251,2910902311,925872959,332098219,735840931,
           396665415,3588844719]

    @staticmethod
    def _rol(x, n): return (x << n) & 0xFFFFFFFF | (x >> (32 - n))
    @staticmethod
    def _bs(X):
        S = SM4._S_BOX
        return (S[X>>24&255]<<24 | S[X>>16&255]<<16 |
                S[X>>8&255]<<8  | S[X&255])
    @staticmethod
    def _T0(X):
        X = SM4._bs(X)
        return X ^ SM4._rol(X,2) ^ SM4._rol(X,10) ^ SM4._rol(X,18) ^ SM4._rol(X,24)
    @staticmethod
    def _T1(X):
        X = SM4._bs(X)
        return X ^ SM4._rol(X,13) ^ SM4._rol(X,23)

    @staticmethod
    def _expand(key, rk):
        K0 = int.from_bytes(key[0:4],  'big') ^ SM4._FK[0]
        K1 = int.from_bytes(key[4:8],  'big') ^ SM4._FK[1]
        K2 = int.from_bytes(key[8:12], 'big') ^ SM4._FK[2]
        K3 = int.from_bytes(key[12:16],'big') ^ SM4._FK[3]
        for i in range(0, 32, 4):
            K0 ^= SM4._T1(K1 ^ K2 ^ K3 ^ SM4._CK[i]);   rk[i]   = K0
            K1 ^= SM4._T1(K2 ^ K3 ^ K0 ^ SM4._CK[i+1]); rk[i+1] = K1
            K2 ^= SM4._T1(K3 ^ K0 ^ K1 ^ SM4._CK[i+2]); rk[i+2] = K2
            K3 ^= SM4._T1(K0 ^ K1 ^ K2 ^ SM4._CK[i+3]); rk[i+3] = K3

    @classmethod
    def _tables(cls):
        if hasattr(cls, '_TT'): return cls._TT
        S = cls._S_BOX
        L = lambda y: y ^ cls._rol(y,2) ^ cls._rol(y,10) ^ cls._rol(y,18) ^ cls._rol(y,24)
        T0,T1,T2,T3 = [0]*256,[0]*256,[0]*256,[0]*256
        for i in range(256):
            s = S[i]
            T0[i]=L(s<<24); T1[i]=L(s<<16); T2[i]=L(s<<8); T3[i]=L(s)
        cls._TT = (T0,T1,T2,T3)
        return cls._TT

    def __init__(self, key: bytes):
        if len(key) != 16: raise ValueError('SM4 key must be 16 bytes')
        self._key = key
        self._rk = [0]*32
        SM4._expand(key, self._rk)
        self._T0, self._T1, self._T2, self._T3 = SM4._tables()

    def _bulk(self, data: bytes, rk) -> bytes:
        n = len(data); out = bytearray(n)
        T0,T1,T2,T3 = self._T0,self._T1,self._T2,self._T3
        unpack_from, pack_into = struct.unpack_from, struct.pack_into
        i = 0
        while i < n:
            X0,X1,X2,X3 = unpack_from('>IIII', data, i)
            for j in range(0, 32, 4):
                t = X1 ^ X2 ^ X3 ^ rk[j]
                X0 ^= T0[t>>24] ^ T1[(t>>16)&255] ^ T2[(t>>8)&255] ^ T3[t&255]
                t = X2 ^ X3 ^ X0 ^ rk[j+1]
                X1 ^= T0[t>>24] ^ T1[(t>>16)&255] ^ T2[(t>>8)&255] ^ T3[t&255]
                t = X3 ^ X0 ^ X1 ^ rk[j+2]
                X2 ^= T0[t>>24] ^ T1[(t>>16)&255] ^ T2[(t>>8)&255] ^ T3[t&255]
                t = X0 ^ X1 ^ X2 ^ rk[j+3]
                X3 ^= T0[t>>24] ^ T1[(t>>16)&255] ^ T2[(t>>8)&255] ^ T3[t&255]
            pack_into('>IIII', out, i, X3, X2, X1, X0)
            i += 16
        return bytes(out)

    def encrypt_bulk(self, d): return self._bulk(d, self._rk)
    def decrypt_bulk(self, d): return self._bulk(d, self._rk[::-1])

# ───────────────────────────────────────────────────────── helpers
def _align_up(x, n): return (x + n - 1) // n * n

def _pad_to_n(d, n):
    p = n - len(d) % n
    return d if p == n else d + b'\x00' * p

class Reader:
    def __init__(self, buf, cur=0): self._b, self._c = buf, cur
    def u1(self, mv=True): return self._u('B', mv)[0]
    def u4(self, mv=True): return self._u('<I', mv)[0]
    def u8(self, mv=True): return self._u('<Q', mv)[0]
    def i4(self, mv=True): return self._u('<i', mv)[0]
    def s(self, n, mv=True): return self._u(f'{n}s', mv)[0]
    def _u(self, f, mv):
        v = struct.unpack_from(f, self._b, self._c)
        if mv: self._c += struct.calcsize(f)
        return v
    def string(self, mv=True):
        n = self.i4(mv)
        if n == 0: return ''
        if not mv:
            return struct.unpack_from(f'{n}s', self._b, self._c + 4)[0] \
                   .rstrip(b'\x00').decode('utf-8','ignore')
        raw = self._u(f'{n}s', True)[0]
        return raw.rstrip(b'\x00').decode('utf-8','ignore')

# ───────────────────────────────────────────────────────── PAK info
class PakInfo:
    def __init__(self, buf, ks):
        r = Reader(buf[-45:])
        self.index_encrypted = ((r.u1() ^ ks[3]) & 255) == 1
        self.magic = r.u4() ^ ks[2]
        self.version = r.u4()
        key = struct.pack('<5I', *ks[4:9])
        self.index_hash = bytes(a^b for a,b in zip(r.s(20), key)) if self.version >= 6 else b''
        self.index_size   = r.u8() ^ (ks[10]<<32 | ks[11])
        self.index_offset = r.u8() ^ (ks[0]<<32  | ks[1])
        if self.version <= 3: self.index_encrypted = False

    @staticmethod
    def _mem_size(_): return 45

class TencentPakInfo(PakInfo):
    def __init__(self, buf, ks):
        super().__init__(buf, ks)
        r = Reader(buf[-TencentPakInfo._mem_size(self.version):])
        ukey = struct.pack('<8I', *ks[7:15])
        self.unk1 = bytes(a^b for a,b in zip(r.s(32), ukey)) if self.version >= 7 else b''
        self.packed_key        = r.s(256) if self.version >= 8 else b''
        self.packed_iv         = r.s(256) if self.version >= 8 else b''
        self.packed_index_hash = r.s(256) if self.version >= 8 else b''
        self.stem_hash         = r.u4() if self.version >= 9 else 0
        self.unk2              = r.u4() if self.version >= 9 else 0
        self.content_org_hash  = r.s(20) if self.version >= 12 else b''

    @staticmethod
    def _mem_size(v):
        return 45 + (32 if v>=7 else 0) + (768 if v>=8 else 0) \
                   + (8  if v>=9 else 0) + (20  if v>=12 else 0)

class PakCompressedBlock:
    def __init__(self, r):
        self.start = r.u8(); self.end = r.u8()

class TencentPakEntry:
    def __init__(self, r, v):
        self.content_hash = r.s(20)
        if v <= 1: _ = r.u8()
        self.offset            = r.u8()
        self.uncompressed_size = r.u8()
        self.compression_method= r.u4() & CM_MASK
        self.size              = r.u8()
        self.unk1              = r.u1() if v >= 5 else 0
        self.unk2              = r.s(20) if v >= 5 else b''
        self.compressed_blocks = []
        if self.compression_method != 0 and v >= 3:
            for _ in range(r.u4()):
                self.compressed_blocks.append(PakCompressedBlock(r))
        self.compression_block_size = r.u4() if v >= 4 else 0
        self.encrypted         = r.u1() == 1 if v >= 4 else False
        self.encryption_method = r.u4() if v >= 12 else 0
        self.index_new_sep     = r.u4() if v >= 12 else 0

# ───────────────────────────────────────────────────────── crypto
class PakCrypto:
    class _LCG:
        def __init__(self, seed): self.state = seed
        def next(self):
            M32, M = 0xFFFFFFFF, 0x80000000
            w = lambda x: (x&M32) if not((x&M32)&M) else (((x&M32)+M)&M32)-M
            x1 = w(1103515245 * self.state)
            self.state = w(x1 + 12345)
            x2 = w(x1 + 77880) if self.state < 0 else self.state
            return (x2 >> 16 & M32) % 32767

    @staticmethod
    def keystream():
        if gmalg is None:
            raise RuntimeError('gmalg required for ZUC')
        z = gmalg.ZUC(ZUC_KEY, ZUC_IV)
        return [struct.unpack('>I', z.generate())[0] for _ in range(16)]

    @staticmethod
    def _xor(buf, x): return bytes(buf[i]^x[i%len(x)] for i in range(len(buf)))

    @staticmethod
    def _hash(buf, n):
        out = b''
        for _ in range(math.ceil(n / 20)):
            out += SHA1.new(buf).digest()
        return out[:n] if len(out) >= n else out + b'\x00'*(n-len(out))

    @staticmethod
    def _meow(buf):
        if len(buf) < 43: return b''
        x1, x2 = buf[1:21], buf[21:]
        x1 = PakCrypto._xor(x1, PakCrypto._hash(x2, len(x1)))
        x2 = PakCrypto._xor(x2, PakCrypto._hash(x1, len(x2)))
        if x2[:20] != SHA1.new(b'\x00'*20).digest(): return b''
        skip = 1 + next((i for i in range(len(x2)) if x2[i] != 0), len(x2))
        return x2[20:][skip:]

    @staticmethod
    def rsa(sig, mod):
        c = int.from_bytes(sig, 'little')
        n = int.from_bytes(mod, 'little')
        m = pow(c, 65537, n).to_bytes(256, 'little').rstrip(b'\x00')
        return PakCrypto._meow(_pad_to_n(m, 4))

    @staticmethod
    def _dec_simple1(ct): return bytes(x ^ SIMPLE1_DECRYPT_KEY for x in ct)

    @staticmethod
    def _dec_simple2(ct):
        if len(ct) % 16: raise ValueError('simple2 not 16-aligned')
        k, = struct.unpack('<I', SIMPLE2_DECRYPT_KEY)
        rk, out = k, []
        for (x,) in struct.iter_unpack('<I', ct):
            rk ^= x; out.append(rk)
        return struct.pack(f'<{len(out)}I', *out)

    @staticmethod
    @lru_cache(maxsize=128)
    def _derive_key(fp: PurePath, em):
        p = fp.stem.lower()
        if em == EM_SM4_2: secret = SM4_SECRET_2
        elif em == EM_SM4_4: secret = SM4_SECRET_4
        else:
            idx = (em - EM_SM4_NEW_BASE) % len(SM4_SECRET_NEW)
            secret = f'{SM4_SECRET_NEW[idx]}{em}'
        return SHA1.new(str(p + secret).encode()).digest()[:16]

    @staticmethod
    @lru_cache(maxsize=128)
    def _sm4(key): return SM4(key)

    @staticmethod
    def _dec_sm4(ct, fp, em):
        return PakCrypto._sm4(PakCrypto._derive_key(fp, em)).decrypt_bulk(ct)

    @staticmethod
    def decrypt_index(ct, info):
        if info.version > 7:
            key = PakCrypto.rsa(info.packed_key, RSA_MOD_1)
            iv  = PakCrypto.rsa(info.packed_iv,  RSA_MOD_1)
            return unpad(AES.new(key, MODE_CBC, iv[:16]).decrypt(ct), AES.block_size)
        return PakCrypto._dec_simple1(ct)

    @staticmethod
    def is_sm4(m):     return m in (EM_SM4_2, EM_SM4_4) or (m & EM_SM4_NEW_MASK) != 0
    @staticmethod
    def is_simple1(m): return m == EM_SIMPLE1
    @staticmethod
    def is_simple2(m): return m in (EM_SIMPLE2, 17)

    @staticmethod
    def align_size(n, em):
        if PakCrypto.is_simple2(em) or PakCrypto.is_sm4(em):
            return _align_up(n, 16)
        return n

    @staticmethod
    def decrypt_block(ct, fp, em):
        if PakCrypto.is_simple1(em): return PakCrypto._dec_simple1(ct)
        if PakCrypto.is_simple2(em): return PakCrypto._dec_simple2(ct)
        if PakCrypto.is_sm4(em):     return PakCrypto._dec_sm4(ct, fp, em)
        raise ValueError(f'Unknown encryption method {em}')

    @staticmethod
    @lru_cache(maxsize=33)
    def block_indices(n, em):
        if not PakCrypto.is_sm4(em): return list(range(n))
        perm, lcg = [], PakCrypto._LCG(n)
        while len(perm) != n:
            x = lcg.next() % n
            if x not in perm: perm.append(x)
        inv = [0]*n
        for i, x in enumerate(perm): inv[x] = i
        return inv

# ───────────────────────────────────────────────────────── PAK file
class TencentPakFile:
    def __init__(self, buffer: bytes):
        self._buf = memoryview(buffer)
        self._files, self._index = [], {}
        self._mp = PurePath()
        self._zstd_dict = None
        ks = PakCrypto.keystream()
        self._info = TencentPakInfo(self._buf, ks)
        self._load_index()

    def _load_index(self):
        raw = bytes(self._buf[self._info.index_offset:][:self._info.index_size])

        def try_aes(data, mod):
            try:
                key = PakCrypto.rsa(self._info.packed_key, mod)
                iv  = PakCrypto.rsa(self._info.packed_iv,  mod)
                if not key or not iv or len(key) < 16 or len(iv) < 16: return None
                dec = AES.new(key, MODE_CBC, iv[:16]).decrypt(data)
                try: res = unpad(dec, AES.block_size)
                except Exception: res = dec.rstrip(b'\x00')
                if not res: return None
                r = Reader(res); r.string(); n = r.u4()
                return res if 0 <= n <= 200000 else None
            except Exception:
                return None

        cands = []
        if self._info.index_encrypted:
            for m in (RSA_MOD_1, RSA_MOD_2):
                d = try_aes(raw, m)
                if d: cands.append(d)
            try: cands.append(PakCrypto._dec_simple1(raw))
            except Exception: pass
        cands.append(raw)

        for d in cands:
            try:
                self._files, self._index = [], {}
                self._parse_index(d)
                if self._index: return
            except Exception:
                continue

    def _parse_index(self, idx: bytes):
        if self._info.version <= 10:
            raise ValueError(f'PAK v{self._info.version} unsupported (need 11+)')
        r = Reader(idx)
        mp = r.string()
        out = PurePath()
        for p in PurePath(mp).parts:
            if p != '..': out /= p
        self._mp = out
        n = min(r.u4(), 200000)
        self._files = [TencentPakEntry(r, self._info.version) for _ in range(n)]
        nd = min(r.u8(), 200000)
        for _ in range(nd):
            dp = PurePath(r.string())
            cnt = min(r.u8(), 200000)
            e = {}
            for _ in range(cnt):
                name = r.string(); idx_ = r.i4(); m = ~idx_
                e[name] = self._files[m] if 0 <= m < len(self._files) else None
            if dp.name.lower() in ('zstddic', 'zsdic') and e:
                self._zdict_entry = e[[*e.keys()][0]]
                self._build_zdict()
                continue
            self._index[dp] = e

    def _build_zdict(self):
        if ZstdCompressionDict is None or not hasattr(self, '_zdict_entry'): return
        try:
            e = self._zdict_entry
            data = self._peek(e.offset, e.size, e.encryption_method)
            if e.encrypted:
                data = PakCrypto.decrypt_block(data, PurePath('zstddic'), e.encryption_method)
            r = Reader(data)
            sz = r.u8(); _ = r.u4(); _ = r.u4()
            self._zstd_dict = ZstdCompressionDict(r.s(sz), DICT_TYPE_AUTO)
        except Exception:
            self._zstd_dict = None

    def _peek(self, off, sz, em):
        sz = PakCrypto.align_size(sz, em)
        return self._buf[off:][:sz]

    def _peek_block(self, blk, em):
        sz = PakCrypto.align_size(blk.end - blk.start, em)
        return self._buf[blk.start:][:sz]

# ───────────────────────────────────────────────────────── write helpers
def _pw_string(s):
    if not s: return struct.pack('<i', 0)
    b = s.encode('utf-8') + b'\x00'
    return struct.pack('<i', len(b)) + b

def _pw_entry(e, v):
    w = bytearray(e.content_hash)
    w += struct.pack('<Q', e.offset)
    w += struct.pack('<Q', e.uncompressed_size)
    w += struct.pack('<I', e.compression_method)
    w += struct.pack('<Q', e.size)
    if v >= 5:
        w += bytes([e.unk1]); w += e.unk2
    if e.compression_method != CM_NONE and v >= 3:
        w += struct.pack('<I', len(e.compressed_blocks))
        for b in e.compressed_blocks:
            w += struct.pack('<QQ', b.start, b.end)
    if v >= 4:
        w += struct.pack('<I', e.compression_block_size)
        w += bytes([1 if e.encrypted else 0])
    if v >= 12:
        w += struct.pack('<II', e.encryption_method, e.index_new_sep)
    return bytes(w)

def _get_dirs_and_mp(pak_file: TencentPakFile):
    raw = bytes(pak_file._buf[
        pak_file._info.index_offset:][:pak_file._info.index_size])
    if pak_file._info.index_encrypted:
        raw = PakCrypto.decrypt_index(raw, pak_file._info)
    r = Reader(raw)
    mp = r.string()
    for _ in range(r.u4()): TencentPakEntry(r, pak_file._info.version)
    dirs = {}
    for _ in range(r.u8()):
        dp = r.string(); cnt = r.u8()
        dirs[dp] = {r.string(): pak_file._files[~r.i4()] for _ in range(cnt)}
    return mp, dirs

def _extract_plain(pf: TencentPakFile, entry, full_path):
    em, cm = entry.encryption_method, entry.compression_method
    if cm == CM_NONE:
        d = pf._peek(entry.offset, entry.size, em)
        if entry.encrypted:
            d = PakCrypto.decrypt_block(d, PurePath(full_path), em)
        return bytes(d[:entry.uncompressed_size])
    out = bytearray()
    for x in PakCrypto.block_indices(len(entry.compressed_blocks), em):
        d = pf._peek_block(entry.compressed_blocks[x], em)
        if entry.encrypted:
            d = PakCrypto.decrypt_block(d, PurePath(full_path), em)
        if cm == CM_ZLIB:
            try: out += zlib.decompress(d)
            except zlib.error: out += d
        elif cm in (CM_ZSTD, CM_ZSTD_DICT):
            zd = pf._zstd_dict if cm == CM_ZSTD_DICT else None
            out += ZstdDecompressor(zd).decompress(d)
        else:
            raise ValueError(f'Unknown compression {cm}')
    return bytes(out)

def _compress(chunk, cm, zd=None):
    if cm == CM_ZLIB: return zlib.compress(chunk, 9)
    if cm in (CM_ZSTD, CM_ZSTD_DICT):
        for lvl in (22, 19, 16, 13, 10, 7, 4, 1):
            try:
                return ZstdCompressor(level=lvl, dict_data=zd, threads=1).compress(chunk)
            except Exception:
                continue
        raise RuntimeError('Zstd compression failed')
    return chunk

def _encrypt_plain(pt, rel, em):
    if PakCrypto.is_simple1(em):
        return bytes(b ^ SIMPLE1_DECRYPT_KEY for b in pt)
    if PakCrypto.is_simple2(em):
        pad = -len(pt) % 16; pt += b'\x00' * pad
        k, = struct.unpack('<I', SIMPLE2_DECRYPT_KEY)
        rk, out = k, []
        for (x,) in struct.iter_unpack('<I', pt):
            c = rk ^ x; out.append(c); rk ^= c
        return struct.pack(f'<{len(out)}I', *out)
    if PakCrypto.is_sm4(em):
        sm = PakCrypto._sm4(PakCrypto._derive_key(rel, em))
        pad = -len(pt) % 16
        if pad: pt += b'\x00' * pad
        return sm.encrypt_bulk(pt)
    return pt

def _write_entry(buf, ne, raw, rel, tpl, zd, force_unenc=False,
                 compression_override=None):
    ne.compression_method = (compression_override
                             if compression_override is not None
                             else tpl.compression_method)
    ne.encryption_method  = 0 if force_unenc else tpl.encryption_method
    ne.encrypted          = False if force_unenc else tpl.encrypted
    ne.unk1               = tpl.unk1
    ne.index_new_sep      = tpl.index_new_sep
    ne.uncompressed_size  = len(raw)

    if ne.compression_method == CM_NONE:
        if ne.encrypted:
            p = raw
            if PakCrypto.is_sm4(ne.encryption_method):
                pad = -len(p) % 16
                if pad: p += b'\x00' * pad
            ct = _encrypt_plain(p, rel, ne.encryption_method)
        else:
            ct = raw
        ne.offset = len(buf); ne.size = len(ct)
        ne.compression_block_size = 0; ne.compressed_blocks = []
        buf += ct
        return

    cs = tpl.compression_block_size or BLOCK_SIZE
    ne.compression_block_size = cs
    chunks = [raw[i:i+cs] for i in range(0, len(raw), cs)]
    if not chunks:
        ne.compressed_blocks = []; ne.offset = len(buf); ne.size = 0; return

    n = len(chunks)
    logical = []
    for c in chunks:
        comp = _compress(c, ne.compression_method, zd)
        if ne.encrypted:
            if PakCrypto.is_sm4(ne.encryption_method):
                pad = -len(comp) % 16
                if pad: comp += b'\x00' * pad
            ct = _encrypt_plain(comp, rel, ne.encryption_method)
        else:
            ct = comp
        logical.append(ct)

    order = (PakCrypto.block_indices(n, ne.encryption_method)
             if ne.encrypted and PakCrypto.is_sm4(ne.encryption_method)
             else list(range(n)))

    phys = [''] * n
    for i in range(n): phys[order[i]] = logical[i]
    phys_blks = []
    for i in range(n):
        blk = PakCompressedBlock.__new__(PakCompressedBlock)
        blk.start = len(buf); blk.end = blk.start + len(phys[i])
        buf += phys[i]; phys_blks.append(blk)

    ne.compressed_blocks = [phys_blks[order[i]] for i in range(n)]
    ne.offset = phys_blks[0].start if phys_blks else len(buf)
    ne.size = sum(b.end - b.start for b in phys_blks)

    ne.content_hash = SHA1.new(bytes(buf[ne.offset:ne.offset+ne.size])).digest()
    ne.unk2 = b'\x00' * 20

def _finalize(pak_file, mp_str, all_dirs, new_files, buf, force_unenc=False):
    v = pak_file._info.version
    ks = PakCrypto.keystream()
    eidx = {id(ne): i for i, ne in enumerate(new_files)}
    old_to_new = {id(pak_file._files[i]): new_files[i]
                  for i in range(len(pak_file._files))}

    idx = bytearray(_pw_string(mp_str))
    idx += struct.pack('<I', len(new_files))
    for ne in new_files: idx += _pw_entry(ne, v)
    idx += struct.pack('<Q', len(all_dirs))

    for dp_str, dfiles in all_dirs.items():
        idx += _pw_string(dp_str)
        idx += struct.pack('<Q', len(dfiles))
        for name, old_e in dfiles.items():
            idx += _pw_string(name)
            found = eidx.get(id(old_e))
            if found is None:
                mapped = old_to_new.get(id(old_e))
                if mapped is not None: found = eidx.get(id(mapped))
            if found is None:
                for i, e in enumerate(new_files):
                    if e.offset == old_e.offset and e.size == old_e.size:
                        found = i; break
            idx += struct.pack('<i', ~found if found is not None else -1)

    index_plain = bytes(idx)

    if pak_file._info.index_encrypted and not force_unenc:
        key = PakCrypto.rsa(pak_file._info.packed_key, RSA_MOD_1)
        iv  = PakCrypto.rsa(pak_file._info.packed_iv,  RSA_MOD_1)
        aes = AES.new(key, MODE_CBC, iv[:16])
        pad = (-len(index_plain)) % 16 or 16
        index_bytes = aes.encrypt(index_plain + bytes([pad]) * pad)
    else:
        index_bytes = index_plain

    idx_off = len(buf); buf += index_bytes

    fsz = TencentPakInfo._mem_size(v)
    footer = bytearray(pak_file._buf[-fsz:])
    if force_unenc:
        footer[-45] = ks[3] & 0xFF  # index_encrypted = 0
    hk = struct.pack('<5I', *ks[4:9])
    new_sha = SHA1.new(index_bytes).digest()
    footer[-36:-16] = bytes(a^b for a,b in zip(new_sha, hk))
    footer[-16:-8]  = ((len(index_bytes) ^ (ks[10]<<32 | ks[11])).to_bytes(8,'little'))
    footer[-8:]     = ((idx_off ^ (ks[0]<<32 | ks[1])).to_bytes(8,'little'))
    buf += footer

# ═════════════════════════════════════════════════════════════════
# PUBLIC API
# ═════════════════════════════════════════════════════════════════

def get_info(pak_bytes: bytes) -> dict:
    pf = TencentPakFile(pak_bytes)
    return {
        'version':        pf._info.version,
        'mount_point':    str(pf._mp),
        'index_size':     pf._info.index_size,
        'index_offset':   pf._info.index_offset,
        'index_encrypted': pf._info.index_encrypted,
        'file_count':     len(pf._files),
        'dir_count':      len(pf._index),
        'has_zstd_dict':  pf._zstd_dict is not None,
    }

def list_files(pak_bytes: bytes) -> list:
    pf = TencentPakFile(pak_bytes)
    files = []
    for dp, dfiles in pf._index.items():
        for name, entry in dfiles.items():
            if entry is None: continue
            full = str(PurePath(dp) / name).replace('\\', '/')
            files.append({
                'path':        full,
                'size':        entry.uncompressed_size,
                'compressed':  entry.size,
                'compression': entry.compression_method,
                'encryption':  entry.encryption_method,
                'encrypted':   bool(entry.encrypted),
            })
    return files

def extract_to_files(pak_bytes: bytes, filter_prefix: Optional[str] = None) -> dict:
    pf = TencentPakFile(pak_bytes)
    out = {}
    for dp, dfiles in pf._index.items():
        for name, entry in dfiles.items():
            if entry is None: continue
            rel = str(PurePath(dp) / name).replace('\\', '/')
            if filter_prefix and not rel.lower().startswith(filter_prefix.lower()):
                continue
            try:
                out[rel] = _extract_plain(pf, entry, rel)
            except Exception as e:
                out[f'{rel}.__error__'] = str(e).encode()
    return out

def unlock_pak(pak_bytes: bytes) -> Tuple[bytes, List[str]]:
    """
    🆕 REMOVE KEY.
    Decrypts every entry, rewrites the PAK with:
      - every entry: encrypted=False, encryption_method=0
      - index: plaintext (no AES/RSA)
      - footer: index_encrypted=0
    Returns (new_pak_bytes, warnings).
    """
    pf = TencentPakFile(pak_bytes)
    mp_str, all_dirs = _get_dirs_and_mp(pf)
    new_files, old_to_new = [], {}
    buf = bytearray()
    warnings = []

    for i, old in enumerate(pf._files):
        ne = _cp.copy(old); ne.compressed_blocks = []
        try:
            pt = _extract_plain(pf, old, f'entry_{i}')
            _write_entry(buf, ne, pt, PurePath(f'entry_{i}'),
                         old, pf._zstd_dict, force_unenc=True)
        except Exception as e:
            warnings.append(f'entry_{i}: {e}')
            raw = bytes(pf._peek(old.offset, old.size, old.encryption_method))
            ne.offset = len(buf); ne.size = len(raw)
            ne.encrypted = False; ne.encryption_method = 0
            ne.compression_method = CM_NONE; ne.compressed_blocks = []
            ne.uncompressed_size = len(raw)
            buf += raw
        new_files.append(ne)
        old_to_new[id(old)] = ne

    _finalize(pf, mp_str, all_dirs, new_files, buf, force_unenc=True)
    return bytes(buf), warnings

def create_clean_pak(template_bytes: bytes, files: Dict[str, bytes],
                     compression: str = 'zlib') -> bytes:
    """
    🆕 NEW FILE WITHOUT KEY.
    Builds a brand-new PAK using the template's schema (version, mount point),
    containing ONLY the given files, all entries stored unencrypted.
    Great for "override patch" PAKs that ship just the modified assets.
    """
    pf = TencentPakFile(template_bytes)
    mp_str, _ = _get_dirs_and_mp(pf)
    cm = {'zlib': CM_ZLIB, 'zstd': CM_ZSTD, 'none': CM_NONE}.get(compression, CM_ZLIB)

    tpl = pf._files[0] if pf._files else TencentPakEntry.__new__(TencentPakEntry)
    if not pf._files:
        tpl.content_hash = b'\x00'*20
        tpl.offset = 0; tpl.uncompressed_size = 0
        tpl.compression_method = CM_NONE; tpl.size = 0
        tpl.unk1 = 0; tpl.unk2 = b'\x00'*20
        tpl.compressed_blocks = []; tpl.compression_block_size = 0
        tpl.encrypted = False; tpl.encryption_method = 0; tpl.index_new_sep = 0

    te = _cp.copy(tpl)
    te.compression_method = cm
    te.compressed_blocks = []
    te.encryption_method = 0
    te.encrypted = False

    new_files, buf, out_dirs = [], bytearray(), {}
    for rel_path, data in files.items():
        ne = _cp.copy(te); ne.compressed_blocks = []
        _write_entry(buf, ne, data, PurePath(rel_path), te, pf._zstd_dict,
                     force_unenc=True, compression_override=cm)
        new_files.append(ne)
        dp = str(PurePath(rel_path).parent).replace('\\', '/')
        if dp and not dp.endswith('/'): dp += '/'
        if dp == '.': dp = ''
        out_dirs.setdefault(dp, {})[PurePath(rel_path).name] = ne

    _finalize(pf, mp_str, out_dirs, new_files, buf, force_unenc=True)
    return bytes(buf)

def inject_files_pak(pak_bytes: bytes, files: Dict[str, bytes]) -> bytes:
    """
    Replaces matching files (by basename, then by exact path) and adds new ones.
    Unmodified entries keep their ORIGINAL encryption & compression.
    Use this when the game still expects an encrypted PAK.
    """
    pf = TencentPakFile(pak_bytes)
    mp_str, all_dirs = _get_dirs_and_mp(pf)

    name_map = {}
    for dp, dfiles in all_dirs.items():
        for name, e in dfiles.items():
            full = str(PurePath(dp) / name).replace('\\', '/')
            name_map.setdefault(name.lower(), []).append((full, e))

    new_files = []
    for e in pf._files:
        ne = _cp.copy(e); ne.compressed_blocks = [_cp.copy(b) for b in e.compressed_blocks]
        new_files.append(ne)
    old_to_new = {id(pf._files[i]): new_files[i] for i in range(len(pf._files))}

    buf = bytearray()
    replaced = set()
    new_entries = {}

    for rel_path, data in files.items():
        fname = PurePath(rel_path).name.lower()
        exact = None
        for cf, ce in name_map.get(fname, []):
            if cf.lower() == rel_path.lower(): exact = (cf, ce); break
        if exact is None:
            cands = name_map.get(fname, [])
            if cands: exact = cands[0]

        if exact:
            full_path, old_e = exact
            ne = old_to_new.get(id(old_e))
            if ne is None:
                ne = _cp.copy(old_e); ne.compressed_blocks = []
                new_files.append(ne); old_to_new[id(old_e)] = ne
            fresh = _cp.copy(old_e); fresh.compressed_blocks = []
            _write_entry(buf, fresh, data, PurePath(full_path),
                         old_e, pf._zstd_dict)
            for i, e in enumerate(new_files):
                if id(e) == id(ne):
                    new_files[i] = fresh; old_to_new[id(old_e)] = fresh; break
            replaced.add(full_path)
            new_entries[full_path] = fresh

    for dp, dfiles in list(all_dirs.items()):
        for name, old_e in list(dfiles.items()):
            full = str(PurePath(dp) / name).replace('\\', '/')
            if full in replaced: continue
            ne = old_to_new.get(id(old_e))
            if ne is None:
                ne = _cp.copy(old_e)
                ne.compressed_blocks = [_cp.copy(b) for b in old_e.compressed_blocks]
                new_files.append(ne); old_to_new[id(old_e)] = ne
            em = old_e.encryption_method
            if old_e.compression_method == CM_NONE:
                sz = PakCrypto.align_size(old_e.size, em) if old_e.encrypted else old_e.size
                ne.offset = len(buf); buf += bytes(pf._buf[old_e.offset:old_e.offset+sz])
            elif old_e.compressed_blocks:
                blks = []
                for ob in old_e.compressed_blocks:
                    unc = ob.end - ob.start
                    enc = PakCrypto.align_size(unc, em) if old_e.encrypted else unc
                    nb = PakCompressedBlock.__new__(PakCompressedBlock)
                    nb.start = len(buf); nb.end = nb.start + unc
                    buf += bytes(pf._buf[ob.start:ob.start+enc]); blks.append(nb)
                ne.compressed_blocks = blks
                ne.offset = blks[0].start

    _finalize(pf, mp_str, all_dirs, new_files, buf, force_unenc=False)
    return bytes(buf)

# ═════════════════════════════════════════════════════════════════
# 🆕 GAME-PATCH AUTOMATION: apply ALL.txt / index.txt / modskin.txt
# ═════════════════════════════════════════════════════════════════
def _parse_all_txt(text: str) -> Dict[str, Dict[str, str]]:
    """ALL.txt: id|hexvalue|name"""
    out = {}
    for line in text.splitlines():
        parts = line.strip().split('|')
        if len(parts) >= 2:
            sid = parts[0].strip()
            out[sid] = {
                'hex':  parts[1].strip().lower(),
                'name': parts[2].strip() if len(parts) >= 3 else '',
            }
    return out

def _parse_index_txt(text: str) -> Dict[str, List[str]]:
    """index.txt: something|something|name|hexindex"""
    out = {}
    for line in text.splitlines():
        parts = line.strip().split('|')
        if len(parts) >= 4:
            out.setdefault(parts[2].strip(), []).append(parts[3].strip().lower())
    return out

def _parse_modskin_txt(text: str) -> List[Tuple[str, str]]:
    """modskin.txt: id, id   (or  id -> id)"""
    pairs = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'): continue
        parts = re.split(r'[,\s\->]+', line)
        if len(parts) >= 2:
            pairs.append((parts[0].strip(), parts[1].strip()))
    return pairs

def auto_patch_pak(pak_bytes: bytes,
                   all_txt: str, index_txt: str, modskin_txt: str,
                   also_null: bool = True) -> Tuple[bytes, dict]:
    """
    Game-patch automation.
    Applies the same hex replacement the desktop tool's mini_process_mod_skin
    does — but works on the PAK directly (no filesystem).

    Returns (new_pak_bytes, report).
    """
    skins     = _parse_all_txt(all_txt)
    index_map = _parse_index_txt(index_txt)
    pairs     = _parse_modskin_txt(modskin_txt)

    if not pairs:
        raise ValueError('No id pairs parsed from modskin.txt')

    ops = []
    for src_id, tgt_id in pairs:
        if src_id not in skins or tgt_id not in skins: continue
        ops.append({
            'search_hex':   skins[tgt_id]['hex'],
            'replace_hex':  skins[src_id]['hex'],
            'search_name':  skins[tgt_id]['name'],
            'replace_name': skins[src_id]['name'],
            'label':        f'{src_id} -> {tgt_id}',
        })
    if not ops:
        raise ValueError('modskin.txt pairs reference unknown IDs in ALL.txt')

    pf = TencentPakFile(pak_bytes)
    mp_str, all_dirs = _get_dirs_and_mp(pf)

    report = {'files_scanned': 0, 'files_changed': 0,
              'replacements': 0, 'errors': []}

    # Map original file paths -> list of (name, entry)
    file_lookup = {}
    for dp, dfiles in all_dirs.items():
        for name, e in dfiles.items():
            full = str(PurePath(dp) / name).replace('\\', '/')
            file_lookup[full] = (dp, name, e)

    new_files, old_to_new = [], {}
    buf = bytearray()
    changed_paths = set()

    for dp, dfiles in list(all_dirs.items()):
        for name, old_e in list(dfiles.items()):
            full = str(PurePath(dp) / name).replace('\\', '/')
            ne = old_to_new.get(id(old_e))
            if ne is None:
                ne = _cp.copy(old_e)
                ne.compressed_blocks = [_cp.copy(b) for b in old_e.compressed_blocks]
                new_files.append(ne); old_to_new[id(old_e)] = ne

            # Only patch non-text binary-ish assets
            if name.lower().endswith('.txt'):
                _copy_raw(buf, pf, ne, old_e); continue

            try:
                plain = _extract_plain(pf, old_e, full)
            except Exception as e:
                report['errors'].append(f'{full}: extract failed ({e})')
                _copy_raw(buf, pf, ne, old_e); continue

            report['files_scanned'] += 1
            hex_data = plain.hex()
            original_hex = hex_data
            file_hits = 0

            for op in ops:
                sh, rh = op['search_hex'], op['replace_hex']
                if sh not in hex_data: continue
                # only replace the 2nd+ occurrence (same rule as desktop tool)
                first = hex_data.find(sh)
                second = hex_data.find(sh, first + len(sh))
                if second == -1: continue
                hex_data = hex_data[:second] + rh + hex_data[second + len(sh):]
                file_hits += 1

            if file_hits:
                try:
                    new_plain = bytes.fromhex(hex_data)
                except ValueError:
                    report['errors'].append(f'{full}: hex decode failed')
                    _copy_raw(buf, pf, ne, old_e); continue

                fresh = _cp.copy(old_e); fresh.compressed_blocks = []
                try:
                    _write_entry(buf, fresh, new_plain, PurePath(full),
                                 old_e, pf._zstd_dict)
                except Exception as e:
                    report['errors'].append(f'{full}: write failed ({e})')
                    _copy_raw(buf, pf, ne, old_e); continue

                for i, e in enumerate(new_files):
                    if id(e) == id(ne):
                        new_files[i] = fresh; old_to_new[id(old_e)] = fresh; break
                changed_paths.add(full)
                report['files_changed'] += 1
                report['replacements'] += file_hits
            else:
                _copy_raw(buf, pf, ne, old_e)

    _finalize(pf, mp_str, all_dirs, new_files, buf, force_unenc=False)
    return bytes(buf), report

def _copy_raw(buf, pf, ne, old_e):
    """Copy an entry's raw bytes without re-encoding."""
    em = old_e.encryption_method
    if old_e.compression_method == CM_NONE:
        sz = PakCrypto.align_size(old_e.size, em) if old_e.encrypted else old_e.size
        ne.offset = len(buf); buf += bytes(pf._buf[old_e.offset:old_e.offset+sz])
    elif old_e.compressed_blocks:
        blks = []
        for ob in old_e.compressed_blocks:
            unc = ob.end - ob.start
            enc = PakCrypto.align_size(unc, em) if old_e.encrypted else unc
            nb = PakCompressedBlock.__new__(PakCompressedBlock)
            nb.start = len(buf); nb.end = nb.start + unc
            buf += bytes(pf._buf[ob.start:ob.start+enc]); blks.append(nb)
        ne.compressed_blocks = blks
        ne.offset = blks[0].start
