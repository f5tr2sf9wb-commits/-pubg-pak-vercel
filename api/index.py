# api/index.py
import os, sys, io, zipfile
from pathlib import Path

_root = Path(__file__).resolve().parent.parent
if str(_root) not in sys.path:
    sys.path.insert(0, str(_root))

from flask import Flask, request, jsonify, send_file, Response
from lib import pak_core

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024


def _err(msg, code=500):
    return jsonify({'error': msg}), code


@app.route('/', methods=['GET'])
def root():
    html = _root / 'public' / 'index.html'
    if html.exists():
        return Response(html.read_text(encoding='utf-8'), mimetype='text/html')
    return Response('<h1>Tencent PAK Tool</h1>', mimetype='text/html')


@app.route('/api/info', methods=['POST'])
def api_info():
    f = request.files.get('file')
    if not f: return _err('missing file', 400)
    try:
        return jsonify(pak_core.get_info(f.read()))
    except Exception as e:
        return _err(str(e))


@app.route('/api/list', methods=['POST'])
def api_list():
    f = request.files.get('file')
    if not f: return _err('missing file', 400)
    try:
        return jsonify({'files': pak_core.list_files(f.read())})
    except Exception as e:
        return _err(str(e))


@app.route('/api/extract', methods=['POST'])
def api_extract():
    f = request.files.get('file')
    if not f: return _err('missing file', 400)
    filt = (request.form.get('filter') or '').strip() or None
    try:
        files = pak_core.extract_to_files(f.read(), filt)
        buf = io.BytesIO()
        errors = []
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as zf:
            for name, content in files.items():
                if name.endswith('.__error__'):
                    errors.append(f'{name[:-10]}: {content.decode(errors="ignore")}')
                    continue
                zf.writestr(name, content)
        buf.seek(0)
        resp = send_file(buf, mimetype='application/zip',
                         as_attachment=True, download_name='extracted.zip')
        if errors: resp.headers['X-Warnings'] = '; '.join(errors[:5])
        return resp
    except Exception as e:
        return _err(str(e))


@app.route('/api/unlock', methods=['POST'])
def api_unlock():
    """🆕 REMOVE KEY — decrypt entire PAK, write plaintext index+entries."""
    f = request.files.get('file')
    if not f: return _err('missing file', 400)
    try:
        out, warnings = pak_core.unlock_pak(f.read())
        resp = send_file(io.BytesIO(out),
                         mimetype='application/octet-stream',
                         as_attachment=True, download_name='unlocked.pak')
        if warnings:
            resp.headers['X-Warnings'] = '; '.join(warnings[:5])
            resp.headers['X-Warning-Count'] = str(len(warnings))
        return resp
    except Exception as e:
        return _err(str(e))


@app.route('/api/create', methods=['POST'])
def api_create():
    """🆕 NEW FILE WITHOUT KEY — build a fresh unencrypted PAK from a ZIP."""
    tpl   = request.files.get('template')
    zfile = request.files.get('files')
    if not tpl:   return _err('missing template', 400)
    if not zfile: return _err('missing files zip', 400)
    compression = request.form.get('compression', 'zlib')
    try:
        files = {}
        with zipfile.ZipFile(io.BytesIO(zfile.read())) as zf:
            for info in zf.infolist():
                if info.is_dir(): continue
                files[info.filename] = zf.read(info.filename)
        out = pak_core.create_clean_pak(tpl.read(), files, compression)
        return send_file(io.BytesIO(out),
                         mimetype='application/octet-stream',
                         as_attachment=True, download_name='created.pak')
    except Exception as e:
        return _err(str(e))


@app.route('/api/inject', methods=['POST'])
def api_inject():
    pak   = request.files.get('pak')
    zfile = request.files.get('files')
    if not pak:   return _err('missing pak', 400)
    if not zfile: return _err('missing files zip', 400)
    try:
        files = {}
        with zipfile.ZipFile(io.BytesIO(zfile.read())) as zf:
            for info in zf.infolist():
                if info.is_dir(): continue
                files[info.filename] = zf.read(info.filename)
        out = pak_core.inject_files_pak(pak.read(), files)
        return send_file(io.BytesIO(out),
                         mimetype='application/octet-stream',
                         as_attachment=True, download_name='injected.pak')
    except Exception as e:
        return _err(str(e))


@app.route('/api/patch', methods=['POST'])
def api_patch():
    """🆕 GAME-PATCH: apply modskin.txt automatically on the PAK."""
    pak = request.files.get('pak')
    all_f = request.files.get('all_txt')
    idx_f = request.files.get('index_txt')
    mod_f = request.files.get('modskin_txt')
    if not pak:   return _err('missing pak', 400)
    if not all_f or not idx_f or not mod_f:
        return _err('missing ALL.txt / index.txt / modskin.txt', 400)
    try:
        out, report = pak_core.auto_patch_pak(
            pak.read(),
            all_f.read().decode('utf-8', 'ignore'),
            idx_f.read().decode('utf-8', 'ignore'),
            mod_f.read().decode('utf-8', 'ignore'),
        )
        resp = send_file(io.BytesIO(out),
                         mimetype='application/octet-stream',
                         as_attachment=True, download_name='patched.pak')
        resp.headers['X-Report'] = str(report['replacements'])
        return resp
    except Exception as e:
        return _err(str(e))


if __name__ == '__main__':
    app.run(debug=True, port=5000)
