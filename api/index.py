import io
import os
import tempfile
import zipfile
from pathlib import Path, PurePath
from flask import Flask, request, send_file, jsonify

from lib.pak_core import TencentPakFile
from lib.pak_ops import (
    strip_encryption, set_password, inject_files,
    build_new_pak, extract_entry,
)
from lib.lua_ops import is_bytecode, decompile, compile_source, auto_strip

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


def _save(f, d):
    p = os.path.join(d, f.filename)
    f.save(p)
    return p


# -------- PAK endpoints (unchanged) --------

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


# -------- NEW: Lua endpoints --------

@app.route('/api/lua/decompile', methods=['POST'])
def api_lua_decompile():
    """Upload .lua bytecode -> get source text."""
    f = request.files.get('file')
    if not f:
        return jsonify(error='no file'), 400
    data = f.read()
    if not is_bytecode(data):
        return jsonify({'source': data.decode('utf-8', errors='replace'),
                        'was_bytecode': False})
    try:
        src = decompile(data)
    except Exception as e:
        return jsonify(error=str(e)), 400
    return jsonify({'source': src, 'was_bytecode': True})


@app.route('/api/lua/compile', methods=['POST'])
def api_lua_compile():
    """Upload source text -> download bytecode."""
    src = request.form.get('source', '')
    if not src:
        return jsonify(error='no source'), 400
    try:
        bc = compile_source(src)
    except Exception as e:
        return jsonify(error=str(e)), 400
    return send_file(io.BytesIO(bc),
                     mimetype='application/octet-stream',
                     download_name='compiled.lua',
                     as_attachment=True)


@app.route('/api/lua/auto-strip', methods=['POST'])
def api_lua_auto_strip():
    """
    Upload .lua (source or bytecode) -> get bytecode with key checks removed.
    Response headers expose the number of replacements and whether it was compiled.
    """
    f = request.files.get('file')
    if not f:
        return jsonify(error='no file'), 400
    data = f.read()
    was_bc = is_bytecode(data)

    if was_bc:
        try:
            new_bc, n, src_after = auto_strip(data)
        except Exception as e:
            return jsonify(error=str(e)), 400
    else:
        src = data.decode('utf-8', errors='replace')
        src_after, n = __import__('lib.lua_ops', fromlist=['strip_key_checks']).strip_key_checks(src)
        try:
            new_bc = compile_source(src_after)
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
    """
    THE ONE-CLICK SOLUTION.

    Upload the original PAK. Server:
      1. extracts every Lua entry,
      2. decompiles bytecode Lua files,
      3. strips key checks,
      4. recompiles with luac5.3 -s,
      5. repacks PAK preserving each entry's original compression and encryption.

    Returns the ready-to-drop PAK.
    """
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

        report = []
        lua_modified = 0
        lua_total = 0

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
                    report.append({'path': full, 'status': 'extract_failed',
                                   'detail': str(ex)})
                    continue

                if name.lower().endswith('.lua'):
                    lua_total += 1
                    try:
                        if is_bytecode(plain):
                            new_bc, n, src_after = auto_strip(plain)
                            with open(out_path, 'wb') as wf:
                                wf.write(new_bc)
                            if n > 0:
                                lua_modified += 1
                            report.append({'path': full, 'status': 'stripped',
                                           'replacements': n,
                                           'was_bytecode': True})
                        else:
                            src_text = plain.decode('utf-8', errors='replace')
                            from lib.lua_ops import strip_key_checks
                            src_after, n = strip_key_checks(src_text)
                            new_bc = compile_source(src_after)
                            with open(out_path, 'wb') as wf:
                                wf.write(new_bc)
                            if n > 0:
                                lua_modified += 1
                            report.append({'path': full, 'status': 'stripped',
                                           'replacements': n,
                                           'was_bytecode': False})
                    except Exception as ex:
                        # fall back: keep original bytes
                        with open(out_path, 'wb') as wf:
                            wf.write(plain)
                        report.append({'path': full, 'status': 'lua_failed',
                                       'detail': str(ex)})
                else:
                    with open(out_path, 'wb') as wf:
                        wf.write(plain)
                    report.append({'path': full, 'status': 'kept'})

        dst = os.path.join(d, 'stripped_' + f.filename)
        try:
            inject_files(src, content_dir, dst)
        except Exception as e:
            return jsonify(error=f'inject failed: {e}',
                           report=report), 400

        resp = send_file(dst, as_attachment=True,
                         download_name=f.filename,
                         mimetype='application/octet-stream')
        resp.headers['X-Lua-Total'] = str(lua_total)
        resp.headers['X-Lua-Modified'] = str(lua_modified)
        return resp
