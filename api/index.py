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
        return jsonify(
            error='index.html not found on server',
            searched=[str(d) for d in CANDIDATE_DIRS],
            cwd=os.getcwd(),
        ), 404
    return send_file(str(p), mimetype='text/html')


@app.route('/debug')
def debug():
    files = []
    for x in BASE_DIR.rglob('*'):
        if x.is_file():
            try:
                files.append(str(x.relative_to(BASE_DIR)))
            except Exception:
                pass
    return jsonify({
        'base': str(BASE_DIR),
        'cwd': os.getcwd(),
        'index_found': str(_find_index()) if _find_index() else None,
        'candidates': {str(d): (d / 'index.html').is_file() for d in CANDIDATE_DIRS},
        'files': sorted(files)[:300],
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
        method = int(request.form.get('method', '2'))
    except ValueError:
        return jsonify(error='bad method'), 400
    with tempfile.TemporaryDirectory() as d:
        src = _save(f, d)
        dst = os.path.join(d, 'enc_' + f.filename)
        try:
            set_password(src, dst, method)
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
