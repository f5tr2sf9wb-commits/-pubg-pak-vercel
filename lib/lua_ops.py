# lib/lua_ops.py
import os
import re
import subprocess
import tempfile

UNLUAC_JAR = '/opt/unluac.jar'
LUAC_BIN = '/usr/bin/luac5.3'


def is_bytecode(data: bytes) -> bool:
    return len(data) >= 4 and data[:4] == b'\x1bLua'


def decompile(bytecode: bytes) -> str:
    """Decompile Lua 5.3 bytecode -> source via unluac."""
    if not os.path.exists(UNLUAC_JAR):
        raise RuntimeError('unluac.jar not available on this server')
    with tempfile.NamedTemporaryFile(suffix='.lua', delete=False) as tf:
        tf.write(bytecode)
        in_path = tf.name
    try:
        r = subprocess.run(['java', '-jar', UNLUAC_JAR, in_path],
                           capture_output=True, timeout=90)
        if r.returncode != 0:
            err = r.stderr.decode('utf-8', errors='replace')[:400]
            raise RuntimeError(f'unluac failed: {err}')
        return r.stdout.decode('utf-8', errors='replace')
    finally:
        try:
            os.unlink(in_path)
        except OSError:
            pass


def compile_source(source: str) -> bytes:
    """Compile Lua source -> Lua 5.3 bytecode, stripped of debug info."""
    with tempfile.NamedTemporaryFile(suffix='.lua', delete=False) as tf:
        tf.write(source.encode('utf-8', errors='replace'))
        in_path = tf.name
    out_path = in_path + '.out'
    try:
        r = subprocess.run([LUAC_BIN, '-s', '-o', out_path, in_path],
                           capture_output=True, timeout=30)
        if r.returncode != 0:
            err = r.stderr.decode('utf-8', errors='replace')[:400]
            raise RuntimeError(f'luac failed: {err}')
        with open(out_path, 'rb') as f:
            return f.read()
    finally:
        for p in (in_path, out_path):
            try:
                os.unlink(p)
            except OSError:
                pass


# Regexes that cover the common key-check shapes in PUBG Lua mods.
# Order matters: more specific patterns first.

_PAT_NOT_KEY = re.compile(
    r'(if\s+)not\s+[\w.:]*[Kk][Ee][Yy][\w.:]*\s*\([^)]*\)\s*(then\b)',
    re.MULTILINE,
)

_PAT_KEY_EQ = re.compile(
    r'(if\s+)'
    r'(?:'
    r'[\w.:]*[Kk][Ee][Yy][\w.:]*\s*(?:==|~=)\s*["\'][^"\']*["\']'
    r'|'
    r'["\'][^"\']*["\']\s*(?:==|~=)\s*[\w.:]*[Kk][Ee][Yy][\w.:]*'
    r'|'
    r'[\w.:]*[Kk][Ee][Yy][\w.:]*\s*\([^)]*\)'
    r')'
    r'(\s*then\b)',
    re.MULTILINE,
)

_PAT_KEY_ASSIGN = re.compile(
    r'(\blocal\s+[\w]*[Kk][Ee][Yy][\w]*\s*=\s*)'
    r'([^\n;]+)(;?)',
    re.MULTILINE,
)


def strip_key_checks(source: str):
    """
    Heuristically neutralise key checks.
    Returns (new_source, replacements_count).
    """
    count = 0

    # `if not <key-call> then`  ->  `if false then`
    source, n = _PAT_NOT_KEY.subn(r'\1false \2', source)
    count += n

    # `if <key-condition> then` ->  `if true then`
    source, n = _PAT_KEY_EQ.subn(r'\1true\2', source)
    count += n

    # `local key = <whatever>`  ->  `local key = true`
    source, n = _PAT_KEY_ASSIGN.subn(r'\1true\3', source)
    count += n

    return source, count


def auto_strip(bytecode: bytes):
    """
    Full pipeline: bytecode -> source -> stripped -> bytecode.
    Returns (new_bytecode, replacements_count, source_after).
    """
    src = decompile(bytecode)
    src2, n = strip_key_checks(src)
    bc = compile_source(src2)
    return bc, n, src2
