import io
import os
import tempfile
import urllib.parse
import zipfile
from pathlib import Path, PurePath
from flask import Flask, request, send_file, jsonify

from lib.pak_core import TencentPakFile
from lib.pak_ops import (
    strip_encryption, set_password, inject_files,
    build_new_pak, extract_entry,
)
from lib.lua_ops import (
    is_bytecode, decompile, disassemble, auto_strip_bytecode, strip_key_checks
)
from lib import lua53

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent
CANDIDATE_DIRS = [
    BASE_DIR / 'public',
    BASE_DIR,
    Path(__file__).resolve().parent,
    BASE_DIR / 'templates',
]


def _find_index():
    for d in CANDIDATE_DIRS:
        p = d / 'index.html'
        if p.is_file():
            return p
    return None


@app.route('/')
@app.route('/index.html')
def serve_index():
    p = _find_index()
    if p is None:
        return jsonify(error='index.html not found',
                       searched=[str(d) for d in CANDIDATE_DIRS]), 404
    return send_file(str(p), mimetype='text/html')


@app.route('/api/health')
def health():
    return jsonify({
        'lua53_parser': True,
        'pure_python': True,
        'unluac_needed': False,
    })


def _save(f, d):
    p = os.path.join(d, f.filename)
    f.save(p)
    return p


@app.route('/api/info', methods=['POST'])
def api_info():
    f = request.files.get('file')
    if not f:
        return jsonify(error='no file'), 400
    with tempfile.TemporaryDirectory() as d:
        src = _save(f, d)
        try:
            pak = TencentPakFile(src, is_od=True, silent=True)
        except Exception as e:
            return jsonify(error=str(e)), 400
        pi = pak._pak_info
        return jsonify({
            'version': pi.version,
            'mount_point': str(pak._mount_point),
            'file_count': len(pak._files),
            'dir_count': len(pak._index),
            'index_offset': pi.index_offset,
            'index_size': pi.index_size,
            'index_encrypted': pi.index_encrypted,
            'has_zstd_dict': pak._zstd_dict is not None,
        })


@app.route('/api/list', methods=['POST'])
def api_list():
    f = request.files.get('file')
    if not f:
        return jsonify(error='no file'), 400
    with tempfile.TemporaryDirectory() as d:
        src = _save(f, d)
        try:
            pak = TencentPakFile(src, is_od=True, silent=True)
        except Exception as e:
            return jsonify(error=str(e)), 400
        files = []
        for dp, fl in pak._index.items():
            dp_s = str(dp).replace('\\', '/')
            if dp_s == '.':
                dp_s = ''
            for name, e in fl.items():
                if e is None:
                    continue
                full = (dp_s + '/' + name) if dp_s else name
                files.append({
                    'path': full,
                    'size': e.uncompressed_size,
                    'stored_size': e.size,
                    'compression': e.compression_method,
                    'encrypted': e.encrypted,
                    'encryption_method': e.encryption_method,
                })
        return jsonify({'count': len(files), 'files': files})


@app.route('/api/extract', methods=['POST'])
def api_extract():
    f = request.files.get('file')
    if not f:
        return jsonify(error='no file'), 400
    with tempfile.TemporaryDirectory() as d:
        src = _save(f, d)
        try:
            pak = TencentPakFile(src, is_od=True, silent=True)
        except Exception as e:
            return jsonify(error=str(e)), 400

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_STORED) as zf:
            for dp, fl in pak._index.items():
                dp_s = str(dp).replace('\\', '/')
                if dp_s == '.':
                    dp_s = ''
                for name, e in fl.items():
                    if e is None:
                        continue
                    full = (dp_s + '/' + name) if dp_s else name
                    try:
                        plain = extract_entry(pak, e, PurePath(name))
                        zf.writestr(full, plain)
                    except Exception as ex:
                        zf.writestr(full + '.error', str(ex).encode())
        buf.seek(0)
        return send_file(buf, as_attachment=True, download_name='extracted.zip',
                         mimetype='application/zip')


@app.route('/api/remove-key', methods=['POST'])
def api_remove_key():
    f = request.files.get('file')
    if not f:
        return jsonify(error='no file'), 400
    with tempfile.TemporaryDirectory() as d:
        src = _save(f, d)
        dst = os.path.join(d, 'clean_' + f.filename)
        try:
            strip_encryption(src, dst)
        except Exception as e:
            return jsonify(error=str(e)), 400
        return send_file(dst, as_attachment=True, download_name=f.filename,
                         mimetype='application/octet-stream')


@app.route('/api/set-password', methods=['POST'])
def api_set_password():
    f = request.files.get('file')
    if not f:
        return jsonify(error='no file'), 400
    try:
        method = int(request.form.get('method', '16'))
    except ValueError:
        return jsonify(error='bad method'), 400
    compress = request.form.get('compress', 'keep')
    with tempfile.TemporaryDirectory() as d:
        src = _save(f, d)
        dst = os.path.join(d, 'enc_' + f.filename)
        try:
            set_password(src, dst, method, compress)
        except Exception as e:
            return jsonify(error=str(e)), 400
        return send_file(dst, as_attachment=True, download_name=f.filename,
                         mimetype='application/octet-stream')


@app.route('/api/inject', methods=['POST'])
def api_inject():
    pak_f = request.files.get('file')
    files_zip = request.files.get('files')
    if not pak_f or not files_zip:
        return jsonify(error='need file + files'), 400
    with tempfile.TemporaryDirectory() as d:
        src = _save(pak_f, d)
        zpath = os.path.join(d, 'files.zip')
        files_zip.save(zpath)
        content_dir = os.path.join(d, 'content')
        os.makedirs(content_dir)
        with zipfile.ZipFile(zpath) as zf:
            zf.extractall(content_dir)
        dst = os.path.join(d, 'patched_' + pak_f.filename)
        try:
            inject_files(src, content_dir, dst)
        except Exception as e:
            return jsonify(error=str(e)), 400
        return send_file(dst, as_attachment=True, download_name=pak_f.filename,
                         mimetype='application/octet-stream')


@app.route('/api/new-pak', methods=['POST'])
def api_new_pak():
    template = request.files.get('template')
    files_zip = request.files.get('files')
    if not template or not files_zip:
        return jsonify(error='need template + files'), 400
    with tempfile.TemporaryDirectory() as d:
        tmpl = _save(template, d)
        zpath = os.path.join(d, 'files.zip')
        files_zip.save(zpath)
        content_dir = os.path.join(d, 'content')
        os.makedirs(content_dir)
        with zipfile.ZipFile(zpath) as zf:
            zf.extractall(content_dir)
        dst = os.path.join(d, 'new.pak')
        try:
            build_new_pak(tmpl, content_dir, dst)
        except Exception as e:
            return jsonify(error=str(e)), 400
        return send_file(dst, as_attachment=True, download_name='new.pak',
                         mimetype='application/octet-stream')


@app.route('/api/lua/decompile', methods=['POST'])
def api_lua_decompile():
    f = request.files.get('file')
    if not f:
        return jsonify(error='no file'), 400
    data = f.read()
    if not is_bytecode(data):
        return jsonify({'source': data.decode('utf-8', errors='replace'),
                        'was_bytecode': False,
                        'strings': sorted(set(lua53.raw_strings(data)))})
    try:
        dis = decompile(data)
        ch = lua53.parse(data)
        protos = lua53.flatten_protos(ch.main)
        strings = []
        for p in protos:
            strings.extend(lua53.proto_strings(p))
        return jsonify({
            'source': dis,
            'was_bytecode': True,
            'proto_count': len(protos),
            'strings': sorted(set(strings)),
        })
    except Exception as e:
        return jsonify({
            'error': str(e),
            'was_bytecode': True,
            'strings': sorted(set(lua53.raw_strings(data))),
            'hex_head': data[:128].hex(),
        })


@app.route('/api/lua/disasm', methods=['POST'])
def api_lua_disasm():
    f = request.files.get('file')
    if not f:
        return jsonify(error='no file'), 400
    data = f.read()
    if not is_bytecode(data):
        return jsonify({'text': data.decode('utf-8', errors='replace'),
                        'was_bytecode': False,
                        'strings': sorted(set(lua53.raw_strings(data)))})
    try:
        text = disassemble(data)
        ch = lua53.parse(data)
        protos = lua53.flatten_protos(ch.main)
        strings = []
        for p in protos:
            strings.extend(lua53.proto_strings(p))
        return jsonify({
            'text': text,
            'was_bytecode': True,
            'proto_count': len(protos),
            'strings': sorted(set(strings)),
        })
    except Exception as e:
        return jsonify({
            'error': str(e),
            'was_bytecode': True,
            'strings': sorted(set(lua53.raw_strings(data))),
            'hex_head': data[:128].hex(),
        })


@app.route('/api/lua/auto-strip', methods=['POST'])
def api_lua_auto_strip():
    f = request.files.get('file')
    if not f:
        return jsonify(error='no file'), 400
    data = f.read()
    was_bc = is_bytecode(data)
    try:
        if was_bc:
            new_bc, n, details = auto_strip_bytecode(data)
        else:
            src = data.decode('utf-8', errors='replace')
            src2, n = strip_key_checks(src)
            new_bc = src2.encode('utf-8', errors='replace')
    except Exception as e:
        return jsonify(error=str(e)), 400
    resp = send_file(io.BytesIO(new_bc),
                     mimetype='application/octet-stream',
                     download_name='stripped.lua',
                     as_attachment=True)
    resp.headers['X-Replacements'] = str(n)
    resp.headers['X-Was-Bytecode'] = '1' if was_bc else '0'
    return resp


@app.route('/api/pak/auto-strip', methods=['POST'])
def api_pak_auto_strip():
    f = request.files.get('file')
    if not f:
        return jsonify(error='no file'), 400

    with tempfile.TemporaryDirectory() as d:
        src = _save(f, d)
        try:
            pak = TencentPakFile(src, is_od=True, silent=True)
        except Exception as e:
            return jsonify(error=str(e)), 400

        content_dir = os.path.join(d, 'content')
        os.makedirs(content_dir)

        lua_total = 0
        lua_modified = 0
        errors = []
        details_all = []

        for dp, fl in pak._index.items():
            dp_s = str(dp).replace('\\', '/')
            if dp_s == '.':
                dp_s = ''
            for name, e in fl.items():
                if e is None:
                    continue
                full = (dp_s + '/' + name) if dp_s else name
                out_path = os.path.join(content_dir, full)
                os.makedirs(os.path.dirname(out_path), exist_ok=True)

                try:
                    plain = extract_entry(pak, e, PurePath(name))
                except Exception as ex:
                    errors.append(f'{full}: extract {ex}')
                    continue

                if name.lower().endswith('.lua'):
                    lua_total += 1
                    try:
                        if is_bytecode(plain):
                            new_bc, n, det = auto_strip_bytecode(plain)
                            with open(out_path, 'wb') as wf:
                                wf.write(new_bc)
                            if n > 0:
                                lua_modified += 1
                            details_all.append(f'{name}: {n} patches: ' + '; '.join(det[:5]))
                        else:
                            src_text = plain.decode('utf-8', errors='replace')
                            src2, n = strip_key_checks(src_text)
                            with open(out_path, 'wb') as wf:
                                wf.write(src2.encode('utf-8'))
                            if n > 0:
                                lua_modified += 1
                    except Exception as ex:
                        with open(out_path, 'wb') as wf:
                            wf.write(plain)
                        errors.append(f'{full}: {ex}')
                else:
                    with open(out_path, 'wb') as wf:
                        wf.write(plain)

        dst = os.path.join(d, 'stripped_' + f.filename)
        try:
            inject_files(src, content_dir, dst)
        except Exception as e:
            return jsonify(error=f'inject failed: {e}', errors=errors), 400

        resp = send_file(dst, as_attachment=True,
                         download_name=f.filename,
                         mimetype='application/octet-stream')
        resp.headers['X-Lua-Total'] = str(lua_total)
        resp.headers['X-Lua-Modified'] = str(lua_modified)
        resp.headers['X-Lua-Errors'] = str(len(errors))
        if errors:
            resp.headers['X-First-Error'] = urllib.parse.quote(errors[0][:240])
        if details_all:
            resp.headers['X-Details'] = urllib.parse.quote(' | '.join(details_all)[:400])
        return resp
