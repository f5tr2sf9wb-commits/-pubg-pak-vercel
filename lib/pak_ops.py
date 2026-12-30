# lib/pak_ops.py
import copy as _cp
import os
import struct
import zlib
from pathlib import PurePath
from Crypto.Hash import SHA1
from zstandard import ZstdCompressor

from .pak_core import (
    TencentPakFile, TencentPakInfo, TencentPakEntry, PakCompressedBlock,
    PakCrypto, PakCompression, SM4, Reader,
    CM_NONE, CM_ZLIB, CM_ZSTD, CM_ZSTD_DICT,
    EM_SIMPLE1, EM_SIMPLE2, EM_SM4_2, EM_SM4_4, EM_SM4_NEW_BASE, EM_UNKNOWN_17,
    SIMPLE1_DECRYPT_KEY, SIMPLE2_DECRYPT_KEY, SIMPLE2_BLOCK_SIZE,
    SM4_SECRET_NEW, SM4_SECRET_2, SM4_SECRET_4,
)


def _pw_string(s: str) -> bytes:
    if not s:
        return struct.pack('<i', 0)
    b = s.encode('utf-8') + b'\x00'
    return struct.pack('<i', len(b)) + b


def _pw_entry(e, version: int) -> bytes:
    w = bytearray(e.content_hash)
    w += struct.pack('<Q', e.offset)
    w += struct.pack('<Q', e.uncompressed_size)
    w += struct.pack('<I', e.compression_method)
    w += struct.pack('<Q', e.size)
    if version >= 5:
        w += bytes([e.unk1])
        w += e.unk2
    if e.compression_method != CM_NONE and version >= 3:
        w += struct.pack('<I', len(e.compressed_blocks))
        for b in e.compressed_blocks:
            w += struct.pack('<QQ', b.start, b.end)
    if version >= 4:
        w += struct.pack('<I', e.compression_block_size)
        w += bytes([1 if e.encrypted else 0])
    if version >= 12:
        w += struct.pack('<II', e.encryption_method, e.index_new_sep)
    return bytes(w)


def _join(dp: str, name: str) -> str:
    if not dp:
        return name
    return (dp + name) if dp.endswith('/') else (dp + '/' + name)


def _parse_raw_index(pak):
    raw = bytes(pak._file_content[pak._pak_info.index_offset:][:pak._pak_info.index_size])
    if pak._pak_info.index_encrypted:
        raw = PakCrypto.decrypt_index(raw, pak._pak_info)
    r = Reader(raw)
    mp = r.string()
    n = r.u4()
    entries = [TencentPakEntry(r, pak._pak_info.version) for _ in range(n)]
    dirs = []
    dc = r.u8()
    for _ in range(dc):
        dp = r.string()
        cnt = r.u8()
        items = []
        for _ in range(cnt):
            name = r.string()
            ei = ~r.i4()
            items.append((name, ei))
        dirs.append([dp, items])
    return mp, entries, dirs


def extract_entry(pak, entry, rel_path):
    em = entry.encryption_method
    cm = entry.compression_method
    if cm == CM_NONE:
        data = bytes(pak._peek_content(entry.offset, entry.size, em))
        if entry.encrypted:
            data = PakCrypto.decrypt_block(data, rel_path, em)
        return data[:entry.uncompressed_size]

    if not entry.compressed_blocks:
        if not entry.size:
            return b''
        data = bytes(pak._peek_content(entry.offset, entry.size, em))
        if entry.encrypted:
            data = PakCrypto.decrypt_block(data, rel_path, em)
        return PakCompression.decompress_block(data, pak._zstd_dict, cm)

    out = bytearray()
    for x in PakCrypto.generate_block_indices(len(entry.compressed_blocks), em):
        blk = entry.compressed_blocks[x]
        raw = bytes(pak._peek_block_content(blk, em))
        if entry.encrypted:
            raw = PakCrypto.decrypt_block(raw, rel_path, em)
        out += PakCompression.decompress_block(raw, pak._zstd_dict, cm)
    return bytes(out)


def _encrypt_single(plain: bytes, rel_path: PurePath, method: int) -> bytes:
    if method == EM_SIMPLE1:
        return bytes((b ^ SIMPLE1_DECRYPT_KEY for b in plain))

    if method == EM_SIMPLE2 or method == EM_UNKNOWN_17:
        pad_len = -len(plain) % SIMPLE2_BLOCK_SIZE
        if pad_len:
            plain = plain + b'\x00' * pad_len
        key, = struct.unpack('<I', SIMPLE2_DECRYPT_KEY)
        rolling = key
        out = []
        for x, in struct.iter_unpack('<I', plain):
            c = rolling ^ x
            out.append(c)
            rolling ^= c
        return struct.pack(f'<{len(out)}I', *out)

    if method == EM_SM4_2:
        secret = SM4_SECRET_2
    elif method == EM_SM4_4:
        secret = SM4_SECRET_4
    else:
        idx = (method - EM_SM4_NEW_BASE) % len(SM4_SECRET_NEW)
        secret = f'{SM4_SECRET_NEW[idx]}{method}'

    key = SHA1.new(str(rel_path.stem.lower() + secret).encode()).digest()[:16]
    sm4 = SM4(key)
    pad_len = -len(plain) % 16
    if pad_len:
        plain = plain + b'\x00' * pad_len
    return sm4.encrypt_bulk(plain)


def _compress_chunk(chunk: bytes, cm: int, zstd_dict=None) -> bytes:
    if cm == CM_ZLIB:
        return zlib.compress(chunk, 9)
    if cm in (CM_ZSTD, CM_ZSTD_DICT):
        if cm == CM_ZSTD_DICT and zstd_dict is not None:
            return ZstdCompressor(level=6, dict_data=zstd_dict).compress(chunk)
        return ZstdCompressor(level=6).compress(chunk)
    return chunk


def _write_index_and_footer(pak, out_buf, mp_str, new_files, new_dirs):
    version = pak._pak_info.version
    ks = PakCrypto.zuc_keystream()
    footer_sz = TencentPakInfo._mem_size(version)
    footer = bytearray(pak._file_content[-footer_sz:])

    idx = bytearray(_pw_string(mp_str))
    idx += struct.pack('<I', len(new_files))
    for ne in new_files:
        idx += _pw_entry(ne, version)
    idx += struct.pack('<Q', len(new_dirs))
    for dp, items in new_dirs:
        idx += _pw_string(dp)
        idx += struct.pack('<Q', len(items))
        for name, ei in items:
            idx += _pw_string(name)
            idx += struct.pack('<i', ~ei)

    index_plain = bytes(idx)
    sha1 = SHA1.new(index_plain).digest()

    new_idx_offset = len(out_buf)
    new_idx_size = len(index_plain)
    out_buf += index_plain

    # Keep original index_encrypted flag and RSA blobs untouched.
    h_key = struct.pack('<5I', *ks[4:9])
    footer[-36:-16] = bytes(a ^ b for a, b in zip(sha1, h_key))
    footer[-16:-8] = (new_idx_size ^ (ks[10] << 32 | ks[11])).to_bytes(8, 'little')
    footer[-8:] = (new_idx_offset ^ (ks[0] << 32 | ks[1])).to_bytes(8, 'little')
    out_buf += footer


def _make_entry(plain: bytes, name: str, dp: str, out_buf: bytearray,
                mp_str: str, old_entry, new_method, compress_mode: str = 'keep'):
    ne = TencentPakEntry.__new__(TencentPakEntry)
    ne.compressed_blocks = []
    ne.unk1 = old_entry.unk1 if old_entry else 0
    ne.index_new_sep = old_entry.index_new_sep if old_entry else 0
    ne.uncompressed_size = len(plain)

    if compress_mode == 'none':
        ne.compression_method = CM_NONE
    elif compress_mode == 'zstd':
        ne.compression_method = CM_ZSTD
    elif compress_mode == 'zlib':
        ne.compression_method = CM_ZLIB
    else:
        ne.compression_method = old_entry.compression_method if old_entry else CM_ZSTD

    if ne.compression_method == CM_NONE:
        ne.compression_block_size = 0
    else:
        cs = old_entry.compression_block_size if (old_entry and old_entry.compression_block_size > 0) else 65536
        ne.compression_block_size = cs

    if new_method is None:
        ne.encrypted = old_entry.encrypted if old_entry else False
        ne.encryption_method = old_entry.encryption_method if old_entry else 0
    elif new_method == -1:
        ne.encrypted = False
        ne.encryption_method = 0
    else:
        ne.encrypted = True
        ne.encryption_method = new_method

    cm = ne.compression_method
    if cm == CM_NONE:
        stored = plain
        if ne.encrypted:
            stored = _encrypt_single(stored, PurePath(name), ne.encryption_method)
        ne.offset = len(out_buf)
        ne.size = len(stored)
        ne.compressed_blocks = []
        out_buf += stored
    else:
        cs = ne.compression_block_size
        chunks = [plain[i:i + cs] for i in range(0, len(plain), cs)]
        if not chunks:
            ne.offset = len(out_buf)
            ne.size = 0
            ne.compressed_blocks = []
        else:
            n = len(chunks)
            logical = []
            for ch in chunks:
                comp = _compress_chunk(ch, cm)
                if ne.encrypted:
                    comp = _encrypt_single(comp, PurePath(name), ne.encryption_method)
                logical.append(comp)

            if ne.encrypted and PakCrypto._is_sm4_method(ne.encryption_method):
                order = PakCrypto.generate_block_indices(n, ne.encryption_method)
            else:
                order = list(range(n))

            phys = [b''] * n
            for li in range(n):
                phys[order[li]] = logical[li]

            phys_blks = []
            for pi in range(n):
                bd = phys[pi]
                blk = PakCompressedBlock.__new__(PakCompressedBlock)
                blk.start = len(out_buf)
                blk.end = blk.start + len(bd)
                out_buf += bd
                phys_blks.append(blk)

            logical_blks = [None] * n
            for li in range(n):
                pi = order[li]
                logical_blks[li] = phys_blks[pi]

            ne.compressed_blocks = logical_blks
            ne.offset = phys_blks[0].start
            ne.size = sum(b.end - b.start for b in phys_blks)

    stored_bytes = bytes(out_buf[ne.offset:ne.offset + ne.size])
    ne.content_hash = SHA1.new(stored_bytes).digest()
    ne.unk2 = SHA1.new((mp_str + _join(dp, name)).lower().encode('utf-8')).digest()
    return ne


def _rebuild_all(pak, out_path, mode: str, method: int = 0, compress: str = 'keep'):
    mp_str, entries, dirs = _parse_raw_index(pak)
    out_buf = bytearray()
    new_entries = []
    new_dirs = []

    for dp, items in dirs:
        new_items = []
        for name, ei in items:
            old = entries[ei] if 0 <= ei < len(entries) else None
            if old is None:
                continue
            plain = extract_entry(pak, old, PurePath(name))
            if mode == 'strip':
                new_method = -1
            elif mode == 'set':
                new_method = method
            else:
                new_method = None
            ne = _make_entry(plain, name, dp, out_buf, mp_str, old, new_method, compress)
            new_entries.append(ne)
            new_items.append((name, len(new_entries) - 1))
        new_dirs.append([dp, new_items])

    _write_index_and_footer(pak, out_buf, mp_str, new_entries, new_dirs)
    with open(out_path, 'wb') as f:
        f.write(out_buf)
    return len(new_entries)


def strip_encryption(pak_path: str, out_path: str) -> int:
    pak = TencentPakFile(pak_path, is_od=True, silent=True)
    return _rebuild_all(pak, out_path, 'strip', compress='keep')


def set_password(pak_path: str, out_path: str, method: int, compress: str = 'keep') -> int:
    pak = TencentPakFile(pak_path, is_od=True, silent=True)
    return _rebuild_all(pak, out_path, 'set', method, compress)


def _copy_entry(entry, pak, out_buf):
    ne = _cp.copy(entry)
    ne.compressed_blocks = [_cp.copy(b) for b in entry.compressed_blocks]
    em = entry.encryption_method
    if entry.compression_method == CM_NONE:
        read_sz = (PakCrypto.align_encrypted_content_size(entry.size, em)
                   if entry.encrypted else entry.size)
        ne.offset = len(out_buf)
        out_buf += bytes(pak._file_content[entry.offset:entry.offset + read_sz])
    elif entry.compressed_blocks:
        new_blks = []
        for ob in entry.compressed_blocks:
            unc = ob.end - ob.start
            enc = (PakCrypto.align_encrypted_content_size(unc, em)
                   if entry.encrypted else unc)
            nb = PakCompressedBlock.__new__(PakCompressedBlock)
            nb.start = len(out_buf)
            nb.end = nb.start + unc
            out_buf += bytes(pak._file_content[ob.start:ob.start + enc])
            new_blks.append(nb)
        ne.compressed_blocks = new_blks
        ne.offset = new_blks[0].start if new_blks else len(out_buf)
    else:
        read_sz = entry.size
        ne.offset = len(out_buf)
        out_buf += bytes(pak._file_content[entry.offset:entry.offset + read_sz])
    return ne


def inject_files(pak_path: str, files_dir: str, out_path: str) -> int:
    pak = TencentPakFile(pak_path, is_od=True, silent=True)
    mp_str, entries, dirs = _parse_raw_index(pak)

    inject_map = {}
    for root, _, files in os.walk(files_dir):
        for fn in files:
            p = os.path.join(root, fn)
            rel = os.path.relpath(p, files_dir).replace('\\', '/')
            inject_map[rel] = p

    out_buf = bytearray()
    new_entries = []
    new_dirs = []
    used = set()
    replaced = 0

    for dp, items in dirs:
        new_items = []
        for name, ei in items:
            old = entries[ei] if 0 <= ei < len(entries) else None
            full = _join(dp, name).replace('\\', '/')
            if old is not None and full in inject_map:
                plain = open(inject_map[full], 'rb').read()
                used.add(full)
                ne = _make_entry(plain, name, dp, out_buf, mp_str, old,
                                 old.encryption_method if old.encrypted else 0, 'keep')
                new_entries.append(ne)
                new_items.append((name, len(new_entries) - 1))
                replaced += 1
            elif old is not None:
                ne = _copy_entry(old, pak, out_buf)
                new_entries.append(ne)
                new_items.append((name, len(new_entries) - 1))
            else:
                tpl = entries[0] if entries else None
                ne = _make_entry(b'', name, dp, out_buf, mp_str, tpl, 0, 'keep')
                new_entries.append(ne)
                new_items.append((name, len(new_entries) - 1))
        new_dirs.append([dp, new_items])

    added = 0
    for rel, path in inject_map.items():
        if rel in used:
            continue
        plain = open(path, 'rb').read()
        name = rel.rsplit('/', 1)[-1]
        dp = rel[:len(rel) - len(name)] if '/' in rel else ''
        tpl = entries[0] if entries else None
        ne = _make_entry(plain, name, dp, out_buf, mp_str, tpl,
                         tpl.encryption_method if tpl and tpl.encrypted else 16, 'keep')
        new_entries.append(ne)
        target = None
        for d in new_dirs:
            if d[0].rstrip('/') == dp.rstrip('/'):
                target = d
                break
        if target is None:
            new_dirs.append([dp, [(name, len(new_entries) - 1)]])
        else:
            target[1].append((name, len(new_entries) - 1))
        added += 1

    _write_index_and_footer(pak, out_buf, mp_str, new_entries, new_dirs)
    with open(out_path, 'wb') as f:
        f.write(out_buf)
    return replaced + added


def build_new_pak(template_path: str, files_dir: str, out_path: str) -> int:
    pak = TencentPakFile(template_path, is_od=True, silent=True)
    mp_str, entries, _dirs = _parse_raw_index(pak)
    tpl = entries[0] if entries else None

    out_buf = bytearray()
    new_entries = []
    new_dirs = []
    dir_index = {}

    for root, _, files in os.walk(files_dir):
        for fn in files:
            p = os.path.join(root, fn)
            rel = os.path.relpath(p, files_dir).replace('\\', '/')
            name = rel.rsplit('/', 1)[-1]
            dp = rel[:len(rel) - len(name)] if '/' in rel else ''
            plain = open(p, 'rb').read()
            ne = _make_entry(plain, name, dp, out_buf, mp_str, tpl,
                             tpl.encryption_method if tpl and tpl.encrypted else 16, 'keep')
            new_entries.append(ne)
            if dp not in dir_index:
                dir_index[dp] = len(new_dirs)
                new_dirs.append([dp, []])
            new_dirs[dir_index[dp]][1].append((name, len(new_entries) - 1))

    _write_index_and_footer(pak, out_buf, mp_str, new_entries, new_dirs)
    with open(out_path, 'wb') as f:
        f.write(out_buf)
    return len(new_entries)
