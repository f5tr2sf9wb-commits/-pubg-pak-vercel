import os
import re
import subprocess
import tempfile

UNLUAC_JAR = '/opt/unluac.jar'
LUAC_BIN = '/usr/bin/luac5.3'


def is_bytecode(data: bytes) -> bool:
    return len(data) >= 4 and data[:4] == b'\x1bLua'


def _run_unluac(args, timeout=90):
    if not os.path.exists(UNLUAC_JAR):
        raise RuntimeError('unluac.jar missing on server')
    try:
        r = subprocess.run(['java', '-jar', UNLUAC_JAR] + args,
                           capture_output=True, timeout=timeout)
        if r.returncode == 0:
            return r
    except Exception:
        pass
    return subprocess.run(['java', '-cp', UNLUAC_JAR, 'unluac.Main'] + args,
                          capture_output=True, timeout=timeout)


def decompile(bytecode: bytes) -> str:
    with tempfile.NamedTemporaryFile(suffix='.lua', delete=False) as tf:
        tf.write(bytecode)
        in_path = tf.name
    try:
        r = _run_unluac([in_path])
        if r.returncode != 0:
            err = (r.stderr or r.stdout).decode('utf-8', errors='replace')[:500]
            raise RuntimeError(f'unluac failed rc={r.returncode}: {err}')
        return r.stdout.decode('utf-8', errors='replace')
    finally:
        try:
            os.unlink(in_path)
        except OSError:
            pass


def disassemble(bytecode: bytes) -> str:
    with tempfile.NamedTemporaryFile(suffix='.lua', delete=False) as tf:
        tf.write(bytecode)
        in_path = tf.name
    try:
        r = subprocess.run([LUAC_BIN, '-l', '-l', in_path],
                           capture_output=True, timeout=30)
        return (r.stdout + r.stderr).decode('utf-8', errors='replace')
    finally:
        try:
            os.unlink(in_path)
        except OSError:
            pass


def compile_source(source: str) -> bytes:
    with tempfile.NamedTemporaryFile(suffix='.lua', delete=False) as tf:
        tf.write(source.encode('utf-8', errors='replace'))
        in_path = tf.name
    out_path = in_path + '.out'
    try:
        r = subprocess.run([LUAC_BIN, '-s', '-o', out_path, in_path],
                           capture_output=True, timeout=30)
        if r.returncode != 0:
            err = r.stderr.decode('utf-8', errors='replace')[:500]
            raise RuntimeError(f'luac failed: {err}')
        with open(out_path, 'rb') as f:
            return f.read()
    finally:
        for p in (in_path, out_path):
            try:
                os.unlink(p)
            except OSError:
                pass


KEYWORDS = re.compile(
    r'(?i)(key|pass|auth|license|serial|token|activate|active|'
    r'verify|check|validate|login|card|code|vip|prompt|input|dialog|password|secret|sign)'
)


def _find_matching_end(lines, start_idx):
    depth = 0
    for i in range(start_idx, len(lines)):
        stripped = re.sub(r'--.*$', '', lines[i])
        opens = 0
        if re.search(r'\bfunction\b', stripped):
            opens += 1
        if re.search(r'(^|[^a-zA-Z_])if\b.*\bthen\b', stripped):
            opens += 1
        if re.search(r'(^|[^a-zA-Z_])(for|while)\b.*\bdo\b', stripped):
            opens += 1
        if re.search(r'(^|[^a-zA-Z_])repeat\b', stripped):
            opens += 1
        if re.search(r'(^|[^a-zA-Z_])do\b', stripped) and not re.search(r'\b(for|while)\b.*\bdo\b', stripped):
            opens += 1
        closes = len(re.findall(r'\bend\b', stripped))
        closes += len(re.findall(r'\buntil\b', stripped))
        depth += opens - closes
        if i > start_idx and depth <= 0:
            return i
    return len(lines) - 1


def _strip_functions(src: str):
    lines = src.splitlines()
    out = []
    i = 0
    count = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r'^(\s*)(local\s+)?function\s+([\w.:]+)\s*\(', line)
        if m and KEYWORDS.search(m.group(3)):
            end_i = _find_matching_end(lines, i)
            indent = m.group(1)
            out.append(line)
            out.append(indent + '    return true')
            if end_i < len(lines):
                out.append(lines[end_i])
            i = end_i + 1
            count += 1
            continue
        m2 = re.match(r'^(\s*)(local\s+)?([\w]+)\s*=\s*function\s*\(', line)
        if m2 and KEYWORDS.search(m2.group(3)):
            end_i = _find_matching_end(lines, i)
            indent = m2.group(1)
            out.append(line)
            out.append(indent + '    return true')
            if end_i < len(lines):
                out.append(lines[end_i])
            i = end_i + 1
            count += 1
            continue
        out.append(line)
        i += 1
    return '\n'.join(out), count


def _strip_if_checks(src: str):
    lines = src.splitlines()
    count = 0
    out = []
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r'^(\s*)if\s+(.+?)\s+then\b', line)
        if m and KEYWORDS.search(m.group(2)):
            end_i = _find_matching_end(lines, i)
            block = '\n'.join(lines[i:end_i + 1])
            if re.search(r'\b(return|os\.exit|error)\b', block):
                out.append(f"{m.group(1)}if false then")
                count += 1
                i += 1
                continue
        out.append(line)
        i += 1
    return '\n'.join(out), count


def strip_key_checks(source: str):
    total = 0
    src, n1 = _strip_functions(source)
    total += n1
    src, n2 = _strip_if_checks(src)
    total += n2
    return src, total


def auto_strip(bytecode: bytes):
    src = decompile(bytecode)
    src2, n = strip_key_checks(src)
    bc = compile_source(src2)
    return bc, n, src2
