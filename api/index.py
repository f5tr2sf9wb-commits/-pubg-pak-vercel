import os, tempfile
from flask import Flask, request, send_file, jsonify
from lib.pak_core import TencentPakFile
from lib.pak_ops import strip_encryption, set_password

app = Flask(__name__)

# ... your existing routes (/api/info, /api/list, /api/extract, ...) unchanged ...

@app.route('/api/remove-key', methods=['POST'])
def remove_key():
    f = request.files.get('file')
    if not f:
        return jsonify(error="no file"), 400
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, f.filename)
        dst = os.path.join(d, "stripped_" + f.filename)
        f.save(src)
        n = strip_encryption(src, dst)
        return send_file(dst, as_attachment=True,
                         download_name=f.filename,
                         mimetype='application/octet-stream')

@app.route('/api/set-password', methods=['POST'])
def set_password_route():
    f = request.files.get('file')
    method = int(request.form.get('method', '2'))
    if not f:
        return jsonify(error="no file"), 400
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, f.filename)
        dst = os.path.join(d, "enc_" + f.filename)
        f.save(src)
        n = set_password(src, dst, method)
        return send_file(dst, as_attachment=True,
                         download_name=f.filename,
                         mimetype='application/octet-stream')
