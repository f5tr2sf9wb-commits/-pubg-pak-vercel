# lib/lua_ops.py
import re
from . import lua53
from .lua53 import (
    decode, encode_ABC, encode_AsBx,
    OP_MOVE, OP_LOADBOOL, OP_JMP, OP_EQ, OP_LT, OP_LE,
    OP_TEST, OP_TESTSET, OP_RETURN, OP_CALL, OP_LOADK,
    flatten_protos, proto_strings, parse, dump, disassemble_all,
)

STRONG_KEYWORDS = [
    '卡密', '激活', '授权', '验证', '请输入', '密码', '错误', '失败', '过期',
    '到期', '绑定', '机器码', '密钥', '激活码', '注册码',
    'enter key', 'invalid key', 'key expired', 'license', 'serial',
    'activate', 'activation', 'password', 'passwd', 'hwid', 'device id',
    'verify key', 'auth key', 'vip', '登录', '登陆', '续费', '购买',
]

MEDIUM_KEYWORDS = [
    'key', 'auth', 'login', 'verify', 'valid', 'token', 'sign', 'check',
    'license', 'serial', 'code', 'prompt', 'input', 'dialog', 'message',
    'toast', 'hint', 'error', 'success', 'expire', 'active', 'bind',
]

FAIL_STRINGS = [
    '失败', '错误', '请输入', '卡密', '过期', '到期', '无效', '未授权',
    '请激活', '请验证', '请绑定', 'invalid', 'error', 'fail', 'expired',
    'denied', 'unauthorized', 'enter key', 'please enter',
]


def is_bytecode(data: bytes) -> bool:
    return len(data) >= 5 and data[:5] == b'\x1bLuaS'


def decompile(bytecode: bytes) -> str:
    ch = parse(bytecode)
    return disassemble_all(ch)


def disassemble(bytecode: bytes) -> str:
    ch = parse(bytecode)
    return disassemble_all(ch)


def _score_strings(strings):
    score = 0
    strong_hits = 0
    medium_hits = 0
    joined = ' \n '.join(strings).lower()
    for kw in STRONG_KEYWORDS:
        if kw.lower() in joined:
            score += 3
            strong_hits += 1
    for kw in MEDIUM_KEYWORDS:
        if re.search(r'(^|[^a-z0-9_])' + re.escape(kw.lower()) + r'([^a-z0-9_]|$)', joined):
            score += 1
            medium_hits += 1
    return score, strong_hits, medium_hits


def _neutralize_proto(p):
    """Replace proto body with: return true"""
    p.maxstacksize = max(p.maxstacksize, 2)
    p.code = [
        encode_ABC(OP_LOADBOOL, 0, 1, 0),  # R(0) = true
        encode_ABC(OP_RETURN, 0, 2, 0),    # return R(0)
    ]
    p.constants = []
    p.protos = []
    p.upvalues = []
    p.upvalue_names = []
    p.locvars = []
    p.lineinfo = []
    return True


def _block_has_fail(p, start, end):
    """Check if instruction range [start, end) references fail/prompt strings or early return"""
    if start < 0:
        start = 0
    if end > len(p.code):
        end = len(p.code)
    if start >= end:
        return False
    fail_score = 0
    for pc in range(start, end):
        inst = p.code[pc]
        op, A, B, C, Bx, sBx = decode(inst)
        if op == OP_LOADK:
            if 0 <= Bx < len(p.constants):
                s = str(p.constants[Bx].as_str()).lower()
                for kw in FAIL_STRINGS:
                    if kw in s:
                        fail_score += 1
        elif op in (OP_EQ, OP_LT, OP_LE, OP_TEST, OP_TESTSET):
            for rk in (B, C):
                if rk >= 256 and rk - 256 < len(p.constants):
                    s = str(p.constants[rk - 256].as_str()).lower()
                    for kw in FAIL_STRINGS:
                        if kw in s:
                            fail_score += 1
        elif op == OP_RETURN:
            # early return B=1 (no values) or B=2 (1 value) often means abort/return
            if B <= 2:
                fail_score += 2
    return fail_score >= 2


def auto_strip_bytecode(bytecode: bytes):
    """
    Parse Lua 5.3 bytecode, find key checks, patch them.
    Returns (new_bytecode, modified_count, details_list)
    """
    ch = parse(bytecode)
    protos = flatten_protos(ch.main)
    details = []
    modified = 0

    # Pass 1: neutralize standalone key-check functions
    for pid in range(1, len(protos)):
        p = protos[pid]
        strings = proto_strings(p)
        score, strong, medium = _score_strings(strings)
        code_len = len(p.code)

        # Skip huge feature functions from total neutralization
        is_huge = code_len > 400 or len(p.protos) > 20

        if (score >= 3 or strong >= 1) and not is_huge:
            # Also ensure it's not a UI builder with tons of constants?
            # Neutralize to return true
            _neutralize_proto(p)
            modified += 1
            details.append(f'Proto #{pid}: neutralized -> return true (score={score}, strong={strong})')
        elif score >= 5 and is_huge:
            # Large function with key strings: use branch bypass below
            details.append(f'Proto #{pid}: large with key strings, trying inline branch bypass')

    # Pass 2: inline conditional branch bypass in all protos
    for pid, p in enumerate(protos):
        code = p.code
        i = 0
        while i < len(code) - 1:
            op, A, B, C, Bx, sBx = decode(code[i])
            if op in (OP_EQ, OP_LT, OP_LE, OP_TEST, OP_TESTSET):
                nop, nA, nB, nC, nBx, nsBx = decode(code[i + 1])
                if nop == OP_JMP:
                    jmp_target = i + 2 + nsBx

                    # check if this test relates to key/fail
                    win_strings = []
                    for pc in range(max(0, i - 12), min(len(code), i + 12)):
                        o2, _, _, _, bx2, _ = decode(code[pc])
                        if o2 == OP_LOADK and 0 <= bx2 < len(p.constants):
                            win_strings.append(str(p.constants[bx2].as_str()))
                        o3, _, b2, c2, _, _ = decode(code[pc])
                        if o3 in (OP_EQ, OP_LT, OP_LE, OP_TEST, OP_TESTSET):
                            for rk in (b2, c2):
                                if rk >= 256 and rk - 256 < len(p.constants):
                                    win_strings.append(str(p.constants[rk - 256].as_str()))

                    w_score, w_strong, w_medium = _score_strings(win_strings)
                    if w_score == 0:
                        # Also check proto-level strings if this proto itself is suspicious
                        p_strings = proto_strings(p)
                        p_score, p_strong, _ = _score_strings(p_strings)
                        if p_score < 3:
                            i += 1
                            continue

                    fall_start = i + 2
                    fall_end = jmp_target if jmp_target > fall_start else fall_start + 10
                    fail_fall = _block_has_fail(p, fall_start, min(fall_end, fall_start + 30))
                    fail_target = _block_has_fail(p, jmp_target, min(len(code), jmp_target + 30))

                    if fail_fall and not fail_target:
                        # skip fail fallthrough: replace test with no-op MOVE 0 0
                        code[i] = encode_ABC(OP_MOVE, 0, 0, 0)
                        modified += 1
                        details.append(f'Proto #{pid} pc {i}: inline fail fallthrough bypassed (skip -> JMP)')
                    elif fail_target and not fail_fall:
                        # skip fail target: replace test with LOADBOOL 0 0 1 (always pc++)
                        code[i] = encode_ABC(OP_LOADBOOL, 0, 0, 1)
                        modified += 1
                        details.append(f'Proto #{pid} pc {i}: inline fail target bypassed (force skip JMP)')
            i += 1

    new_bytes = dump(ch)
    return new_bytes, modified, details


def strip_key_checks(source: str):
    """Fallback for plaintext Lua source (not bytecode)."""
    # Simple text-based stripping if someone uploads source
    count = 0
    lines = source.splitlines()
    out = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if re.search(r'\b(check_key|verify|auth|login|is_key|key_check)\b', line, re.I):
            out.append(line)
            out.append('    return true')
            i += 1
            count += 1
            continue
        out.append(line)
        i += 1
    return '\n'.join(out), count


def auto_strip(bytecode: bytes):
    new_bc, n, details = auto_strip_bytecode(bytecode)
    return new_bc, n, details
