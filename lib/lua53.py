"""Lua 5.3 binary chunk reader, writer, validator, disassembler and analyzer.

The pseudo-decompiler emits register-oriented pseudocode, not guaranteed
source-equivalent Lua. The module never executes the inspected chunk.
"""
from __future__ import annotations

import math
import struct
from dataclasses import dataclass, field
from typing import Optional


OPNAMES = [
    "MOVE", "LOADK", "LOADKX", "LOADBOOL", "LOADNIL", "GETUPVAL",
    "GETTABUP", "GETTABLE", "SETTABUP", "SETUPVAL", "SETTABLE",
    "NEWTABLE", "SELF", "ADD", "SUB", "MUL", "MOD", "POW", "DIV",
    "IDIV", "BAND", "BOR", "BXOR", "SHL", "SHR", "UNM", "BNOT",
    "NOT", "LEN", "CONCAT", "JMP", "EQ", "LT", "LE", "TEST",
    "TESTSET", "CALL", "TAILCALL", "RETURN", "FORLOOP", "FORPREP",
    "TFORCALL", "TFORLOOP", "SETLIST", "CLOSURE", "VARARG", "EXTRAARG",
]

(
    OP_MOVE, OP_LOADK, OP_LOADKX, OP_LOADBOOL, OP_LOADNIL, OP_GETUPVAL,
    OP_GETTABUP, OP_GETTABLE, OP_SETTABUP, OP_SETUPVAL, OP_SETTABLE,
    OP_NEWTABLE, OP_SELF, OP_ADD, OP_SUB, OP_MUL, OP_MOD, OP_POW,
    OP_DIV, OP_IDIV, OP_BAND, OP_BOR, OP_BXOR, OP_SHL, OP_SHR, OP_UNM,
    OP_BNOT, OP_NOT, OP_LEN, OP_CONCAT, OP_JMP, OP_EQ, OP_LT, OP_LE,
    OP_TEST, OP_TESTSET, OP_CALL, OP_TAILCALL, OP_RETURN, OP_FORLOOP,
    OP_FORPREP, OP_TFORCALL, OP_TFORLOOP, OP_SETLIST, OP_CLOSURE,
    OP_VARARG, OP_EXTRAARG,
) = range(47)

MAXARG_sBx = 131071
BITRK = 1 << 8
MAXARG_Bx = (1 << 18) - 1


def decode(inst: int):
    """Return (opcode, A, B, C, Bx, sBx) for a 32-bit Lua instruction."""
    if not isinstance(inst, int) or not 0 <= inst <= 0xFFFFFFFF:
        raise ValueError("instruction must be an unsigned 32-bit integer")
    op = inst & 0x3F
    a = (inst >> 6) & 0xFF
    c = (inst >> 14) & 0x1FF
    b = (inst >> 23) & 0x1FF
    bx = (inst >> 14) & 0x3FFFF
    return op, a, b, c, bx, bx - MAXARG_sBx


def encode_ABC(op: int, A: int, B: int, C: int) -> int:
    _check_range("opcode", op, 0, 0x3F)
    _check_range("A", A, 0, 0xFF)
    _check_range("B", B, 0, 0x1FF)
    _check_range("C", C, 0, 0x1FF)
    return op | (A << 6) | (C << 14) | (B << 23)


def encode_ABx(op: int, A: int, Bx: int) -> int:
    _check_range("opcode", op, 0, 0x3F)
    _check_range("A", A, 0, 0xFF)
    _check_range("Bx", Bx, 0, MAXARG_Bx)
    return op | (A << 6) | (Bx << 14)


def encode_AsBx(op: int, A: int, sBx: int) -> int:
    _check_range("sBx", sBx, -MAXARG_sBx, MAXARG_sBx)
    return encode_ABx(op, A, sBx + MAXARG_sBx)


def _check_range(name, value, low, high):
    if not isinstance(value, int) or not low <= value <= high:
        raise ValueError(f"{name} must be an integer in [{low}, {high}]")


@dataclass
class Constant:
    tag: int
    value: object = None

    def as_str(self):
        if self.tag == 0:
            return None
        if self.tag == 1:
            return bool(self.value)
        if self.tag in (3, 19):
            return self.value
        if self.tag in (4, 20):
            if self.value is None:
                return None
            return self.value.decode("utf-8", errors="replace")
        return self.value


@dataclass
class Proto:
    source: Optional[bytes] = None
    linedefined: int = 0
    lastlinedefined: int = 0
    numparams: int = 0
    is_vararg: int = 0
    maxstacksize: int = 0
    code: list[int] = field(default_factory=list)
    constants: list[Constant] = field(default_factory=list)
    upvalues: list[tuple[int, int]] = field(default_factory=list)
    protos: list["Proto"] = field(default_factory=list)
    lineinfo: bytes = b""
    locvars: list[tuple[Optional[bytes], int, int]] = field(default_factory=list)
    upvalue_names: list[Optional[bytes]] = field(default_factory=list)


@dataclass
class Chunk:
    version: int = 0x53
    format: int = 0
    luac_data: bytes = b"\x19\x93\r\n\x1a\n"
    int_size: int = 4
    sizet_size: int = 8
    inst_size: int = 4
    lua_int_size: int = 8
    lua_num_size: int = 8
    luac_int: int = 0x5678
    luac_num: float = 370.5
    main: Optional[Proto] = None
    endian: str = "<"


class _Reader:
    def __init__(self, data: bytes, endian="<"):
        self.data = data
        self.pos = 0
        self.endian = endian
        self.sizet_size = 8
        self.lua_int_size = 8
        self.lua_num_size = 8

    def read(self, n):
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError(
                f"unexpected EOF at offset {self.pos}: need {n}, "
                f"have {len(self.data) - self.pos}"
            )
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def u8(self):
        return self.read(1)[0]

    def i32(self):
        return struct.unpack(self.endian + "i", self.read(4))[0]

    def u32(self):
        return struct.unpack(self.endian + "I", self.read(4))[0]

    def read_sizet(self):
        fmt = {4: "I", 8: "Q"}.get(self.sizet_size)
        if fmt is None:
            raise ValueError(f"unsupported size_t width: {self.sizet_size}")
        return struct.unpack(self.endian + fmt, self.read(self.sizet_size))[0]

    def read_int(self):
        fmt = {4: "i", 8: "q"}.get(self.lua_int_size)
        if fmt is None:
            raise ValueError(f"unsupported lua_Integer width: {self.lua_int_size}")
        return struct.unpack(self.endian + fmt, self.read(self.lua_int_size))[0]

    def read_num(self):
        fmt = {4: "f", 8: "d"}.get(self.lua_num_size)
        if fmt is None:
            raise ValueError(f"unsupported lua_Number width: {self.lua_num_size}")
        return struct.unpack(self.endian + fmt, self.read(self.lua_num_size))[0]


class _Writer:
    def __init__(self, chunk: Chunk):
        self.buf = bytearray()
        self.ch = chunk
        self.endian = chunk.endian

    def raw(self, b):
        self.buf += b

    def u8(self, v):
        self.buf.append(v & 0xFF)

    def i32(self, v):
        self.buf += struct.pack(self.endian + "i", v)

    def u32(self, v):
        self.buf += struct.pack(self.endian + "I", v & 0xFFFFFFFF)

    def write_sizet(self, v):
        fmt = {4: "I", 8: "Q"}.get(self.ch.sizet_size)
        if fmt is None:
            raise ValueError("unsupported size_t width")
        self.buf += struct.pack(self.endian + fmt, v)

    def write_int(self, v):
        fmt = {4: "i", 8: "q"}.get(self.ch.lua_int_size)
        if fmt is None:
            raise ValueError("unsupported lua_Integer width")
        self.buf += struct.pack(self.endian + fmt, v)

    def write_num(self, v):
        fmt = {4: "f", 8: "d"}.get(self.ch.lua_num_size)
        if fmt is None:
            raise ValueError("unsupported lua_Number width")
        self.buf += struct.pack(self.endian + fmt, v)


def _read_string(r: _Reader):
    size = r.u8()
    if size == 0:
        return None
    if size == 0xFF:
        size = r.read_sizet()
    if size == 0:
        raise ValueError("invalid non-null Lua string with zero size")
    raw = r.read(size)
    if not raw.endswith(b"\x00"):
        raise ValueError("Lua string is missing its terminating NUL")
    return raw[:-1]


def _write_string(w: _Writer, value):
    if value is None:
        w.u8(0)
        return
    if isinstance(value, str):
        value = value.encode("utf-8")
    if not isinstance(value, (bytes, bytearray)):
        raise TypeError("Lua strings must be bytes, bytearray, str, or None")
    size = len(value) + 1
    if size < 0xFF:
        w.u8(size)
    else:
        w.u8(0xFF)
        w.write_sizet(size)
    w.raw(value)
    w.u8(0)


def _count(r, label, maximum=2_000_000):
    n = r.i32()
    if n < 0 or n > maximum:
        raise ValueError(f"invalid {label} count {n} at offset {r.pos - 4}")
    return n


def _read_proto(r: _Reader, depth=0, max_depth=200):
    if depth > max_depth:
        raise ValueError("prototype nesting limit exceeded")
    p = Proto()
    p.source = _read_string(r)
    p.linedefined = r.i32()
    p.lastlinedefined = r.i32()
    p.numparams = r.u8()
    p.is_vararg = r.u8()
    p.maxstacksize = r.u8()

    p.code = [r.u32() for _ in range(_count(r, "code", 2_000_000))]

    p.constants = []
    for _ in range(_count(r, "constant", 2_000_000)):
        tag = r.u8()
        if tag == 0:
            value = None
        elif tag == 1:
            value = r.u8() != 0
        elif tag == 3:
            value = r.read_num()
        elif tag == 19:
            value = r.read_int()
        elif tag in (4, 20):
            value = _read_string(r)
        else:
            raise ValueError(f"unknown constant tag {tag} at offset {r.pos - 1}")
        p.constants.append(Constant(tag, value))

    p.upvalues = [(r.u8(), r.u8()) for _ in range(_count(r, "upvalue", 100_000))]
    p.protos = [
        _read_proto(r, depth + 1, max_depth)
        for _ in range(_count(r, "prototype", 100_000))
    ]

    nline = _count(r, "lineinfo", 2_000_000)
    p.lineinfo = r.read(nline * 4) if nline else b""

    p.locvars = []
    for _ in range(_count(r, "local variable", 200_000)):
        p.locvars.append((_read_string(r), r.i32(), r.i32()))

    p.upvalue_names = [
        _read_string(r) for _ in range(_count(r, "upvalue name", 100_000))
    ]
    return p


def _write_proto(w: _Writer, p: Proto):
    _write_string(w, p.source)
    w.i32(p.linedefined)
    w.i32(p.lastlinedefined)
    w.u8(p.numparams)
    w.u8(p.is_vararg)
    w.u8(p.maxstacksize)

    w.i32(len(p.code))
    for inst in p.code:
        w.u32(inst)

    w.i32(len(p.constants))
    for c in p.constants:
        w.u8(c.tag)
        if c.tag == 0:
            continue
        if c.tag == 1:
            w.u8(1 if c.value else 0)
        elif c.tag == 3:
            w.write_num(c.value)
        elif c.tag == 19:
            w.write_int(c.value)
        elif c.tag in (4, 20):
            _write_string(w, c.value)
        else:
            raise ValueError(f"unsupported constant tag {c.tag}")

    w.i32(len(p.upvalues))
    for instack, idx in p.upvalues:
        w.u8(instack)
        w.u8(idx)

    w.i32(len(p.protos))
    for child in p.protos:
        _write_proto(w, child)

    if len(p.lineinfo) % 4:
        raise ValueError("lineinfo length must be a multiple of four")
    w.i32(len(p.lineinfo) // 4)
    w.raw(p.lineinfo)

    w.i32(len(p.locvars))
    for name, startpc, endpc in p.locvars:
        _write_string(w, name)
        w.i32(startpc)
        w.i32(endpc)

    w.i32(len(p.upvalue_names))
    for name in p.upvalue_names:
        _write_string(w, name)


def parse(data: bytes, *, strict=True, max_depth=200) -> Chunk:
    """Parse a Lua 5.3 binary chunk."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    data = bytes(data)
    if len(data) < 33 or data[:4] != b"\x1bLua":
        raise ValueError("not a Lua binary chunk")
    if data[4] != 0x53:
        raise ValueError(f"unsupported Lua version {data[4]:#x}")
    if data[5] != 0:
        raise ValueError(f"unsupported Lua format {data[5]}")
    if data[6:12] != b"\x19\x93\r\n\x1a\n":
        raise ValueError("invalid Lua signature data")

    # Lua's LUAC_INT test value determines byte order.
    endian = "<"
    int_size, sizet_size, inst_size, lua_int_size, lua_num_size = data[12:17]
    if int_size != 4 or inst_size != 4:
        raise ValueError("Lua 5.3 chunks require 4-byte int and instruction fields")
    if sizet_size not in (4, 8) or lua_int_size not in (4, 8) or lua_num_size not in (4, 8):
        raise ValueError("unsupported numeric field size")

    # Header is 17 bytes; read the test integer in both byte orders.
    probe = data[17:17 + lua_int_size]
    if len(probe) != lua_int_size:
        raise ValueError("truncated Lua header")
    if int.from_bytes(probe, "little", signed=True) == 0x5678:
        endian = "<"
    elif int.from_bytes(probe, "big", signed=True) == 0x5678:
        endian = ">"
    else:
        raise ValueError("invalid LUAC_INT test value")

    r = _Reader(data, endian)
    r.read(17)
    ch = Chunk(
        version=data[4], format=data[5], luac_data=data[6:12],
        int_size=int_size, sizet_size=sizet_size, inst_size=inst_size,
        lua_int_size=lua_int_size, lua_num_size=lua_num_size, endian=endian,
    )
    r.sizet_size = sizet_size
    r.lua_int_size = lua_int_size
    r.lua_num_size = lua_num_size
    ch.luac_int = r.read_int()
    ch.luac_num = r.read_num()
    if ch.luac_int != 0x5678 or not math.isclose(ch.luac_num, 370.5, rel_tol=0, abs_tol=1e-6):
        raise ValueError("Lua header test values do not match")
    r.sizet_size = sizet_size
    ch.main = _read_proto(r, max_depth=max_depth)
    if strict and r.pos != len(data):
        raise ValueError(f"{len(data) - r.pos} trailing bytes after main prototype")
    return ch


def dump(ch: Chunk) -> bytes:
    """Serialize a Chunk object into a Lua 5.3 binary chunk."""
    if ch.main is None:
        raise ValueError("chunk has no main prototype")
    if ch.version != 0x53 or ch.format != 0:
        raise ValueError("only standard Lua 5.3 chunks are supported")
    if len(ch.luac_data) != 6:
        raise ValueError("luac_data must be exactly six bytes")
    if ch.endian not in ("<", ">"):
        raise ValueError("endian must be '<' or '>'")
    w = _Writer(ch)
    w.raw(b"\x1bLua")
    w.u8(ch.version)
    w.u8(ch.format)
    w.raw(ch.luac_data)
    for size in (ch.int_size, ch.sizet_size, ch.inst_size, ch.lua_int_size, ch.lua_num_size):
        w.u8(size)
    w.write_int(ch.luac_int)
    w.write_num(ch.luac_num)
    _write_proto(w, ch.main)
    return bytes(w.buf)


def flatten_protos(main: Proto):
    out = []

    def rec(p):
        out.append(p)
        for child in p.protos:
            rec(child)

    rec(main)
    return out


def proto_strings(p: Proto):
    out = []
    for c in p.constants:
        if c.tag in (4, 20) and c.value:
            out.append(c.as_str())
    for name, _, _ in p.locvars:
        if name:
            out.append(name.decode("utf-8", errors="replace"))
    for name in p.upvalue_names:
        if name:
            out.append(name.decode("utf-8", errors="replace"))
    return out


def raw_strings(data: bytes, minimum=4):
    """Extract printable UTF-8-ish runs from arbitrary binary data."""
    out, cur = [], bytearray()
    for byte in data:
        if 32 <= byte < 127 or byte >= 0x80:
            cur.append(byte)
        else:
            if len(cur) >= minimum:
                out.append(cur.decode("utf-8", errors="replace"))
            cur.clear()
    if len(cur) >= minimum:
        out.append(cur.decode("utf-8", errors="replace"))
    seen, result = set(), []
    for value in out:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def _rk(value, constants):
    if value & BITRK:
        index = value & 0xFF
        return f"K[{index}]" if index < len(constants) else f"K[{index}]<out-of-range>"
    return f"R{value}"


def _constant_repr(constants, index):
    if not 0 <= index < len(constants):
        return f"K[{index}]<out-of-range>"
    c = constants[index]
    if c.tag in (4, 20):
        return f"K[{index}]={c.as_str()!r}"
    return f"K[{index}]={c.value!r}"


def disassemble_proto(p: Proto, pid=0):
    out = [
        f"=== Proto #{pid} lines {p.linedefined}..{p.lastlinedefined} "
        f"params={p.numparams} vararg={p.is_vararg} stack={p.maxstacksize} ==="
    ]
    if p.constants:
        out.append("constants:")
        for i, c in enumerate(p.constants):
            out.append(f"  {_constant_repr(p.constants, i)} (tag={c.tag})")
    if p.upvalues:
        out.append(f"upvalues: {p.upvalues}")
    if p.protos:
        out.append(f"subprotos: {len(p.protos)}")
    out.append("code:")

    for pc, inst in enumerate(p.code):
        op, a, b, c, bx, sbx = decode(inst)
        name = OPNAMES[op] if op < len(OPNAMES) else f"OP{op}"
        if op in (OP_JMP, OP_FORLOOP, OP_FORPREP, OP_TFORLOOP):
            out.append(f"  {pc:04d} {name:10s} A={a} sBx={sbx} -> {pc + 1 + sbx}")
        elif op == OP_LOADK:
            out.append(f"  {pc:04d} {name:10s} A={a} {_constant_repr(p.constants, bx)}")
        elif op == OP_LOADKX:
            out.append(f"  {pc:04d} {name:10s} A={a} (constant index in following EXTRAARG)")
        elif op in (OP_EQ, OP_LT, OP_LE):
            out.append(f"  {pc:04d} {name:10s} A={a} B={_rk(b, p.constants)} C={_rk(c, p.constants)}")
        elif op in (OP_GETTABUP,):
            out.append(f"  {pc:04d} {name:10s} A={a} UpVal[{b}] {_rk(c, p.constants)}")
        elif op in (OP_GETTABLE,):
            out.append(f"  {pc:04d} {name:10s} A={a} R{b} {_rk(c, p.constants)}")
        elif op == OP_SETTABUP:
            out.append(f"  {pc:04d} {name:10s} UpVal[{a}] {_rk(b, p.constants)} {_rk(c, p.constants)}")
        elif op == OP_SETTABLE:
            out.append(f"  {pc:04d} {name:10s} R{a} {_rk(b, p.constants)} {_rk(c, p.constants)}")
        elif op in (OP_ADD, OP_SUB, OP_MUL, OP_MOD, OP_POW, OP_DIV, OP_IDIV,
                    OP_BAND, OP_BOR, OP_BXOR, OP_SHL, OP_SHR):
            out.append(f"  {pc:04d} {name:10s} A={a} B={_rk(b, p.constants)} C={_rk(c, p.constants)}")
        elif op in (OP_MOVE, OP_LOADBOOL, OP_LOADNIL, OP_GETUPVAL, OP_SETUPVAL,
                    OP_UNM, OP_BNOT, OP_NOT, OP_LEN, OP_TEST, OP_TESTSET,
                    OP_CALL, OP_TAILCALL, OP_RETURN, OP_VARARG, OP_NEWTABLE,
                    OP_SELF, OP_CONCAT, OP_TFORCALL, OP_SETLIST, OP_CLOSURE,
                    OP_EXTRAARG):
            out.append(f"  {pc:04d} {name:10s} A={a} B={b} C={c} Bx={bx}")
        else:
            out.append(f"  {pc:04d} {name:10s} A={a} B={b} C={c} Bx={bx}")
    return "\n".join(out)


def disassemble_all(ch: Chunk) -> str:
    if ch.main is None:
        raise ValueError("chunk has no main prototype")
    out = []
    for pid, proto in enumerate(flatten_protos(ch.main)):
        out.append(disassemble_proto(proto, pid))
    return "\n\n".join(out)


def validate_chunk(ch: Chunk):
    """Return a list of structural warnings/errors; does not execute the chunk."""
    issues = []
    if ch.main is None:
        return ["missing main prototype"]
    for pid, p in enumerate(flatten_protos(ch.main)):
        prefix = f"proto {pid}: "
        if p.maxstacksize == 0:
            issues.append(prefix + "maxstacksize is zero")
        if p.numparams > p.maxstacksize:
            issues.append(prefix + "parameter count exceeds maxstacksize")
        if p.lineinfo and len(p.lineinfo) != len(p.code) * 4:
            issues.append(prefix + "lineinfo count differs from instruction count")
        for pc, inst in enumerate(p.code):
            op, a, b, c, bx, sbx = decode(inst)
            if op >= len(OPNAMES):
                issues.append(prefix + f"pc {pc}: unknown opcode {op}")
                continue
            if op in (OP_LOADK,) and bx >= len(p.constants):
                issues.append(prefix + f"pc {pc}: constant index {bx} out of range")
            if op == OP_CLOSURE and bx >= len(p.protos):
                issues.append(prefix + f"pc {pc}: child prototype index {bx} out of range")
            if op in (OP_JMP, OP_FORLOOP, OP_FORPREP, OP_TFORLOOP):
                target = pc + 1 + sbx
                if not 0 <= target < len(p.code):
                    issues.append(prefix + f"pc {pc}: jump target {target} out of range")
            if op == OP_LOADKX:
                if pc + 1 >= len(p.code):
                    issues.append(prefix + f"pc {pc}: LOADKX missing EXTRAARG")
                else:
                    next_op = decode(p.code[pc + 1])[0]
                    if next_op != OP_EXTRAARG:
                        issues.append(prefix + f"pc {pc}: LOADKX not followed by EXTRAARG")
        for i, (_, start, end) in enumerate(p.locvars):
            if start < 0 or end < start or end > len(p.code):
                issues.append(prefix + f"local variable {i} has invalid PC range")
    return issues


# ---------------------------------------------------------------------------
# Analysis and safe editing helpers
# ---------------------------------------------------------------------------

def replace_constant(proto: Proto, index: int, value, *, tag=None):
    """Replace a constant in-place. If tag is omitted, preserve its current tag.

    String values are stored as UTF-8 bytes for Lua string constants.
    """
    if not 0 <= index < len(proto.constants):
        raise IndexError("constant index out of range")
    old = proto.constants[index]
    new_tag = old.tag if tag is None else tag
    if new_tag in (4, 20) and isinstance(value, str):
        value = value.encode("utf-8")
    if new_tag not in (0, 1, 3, 19, 4, 20):
        raise ValueError(f"unsupported Lua constant tag: {new_tag}")
    if new_tag == 0:
        value = None
    if new_tag == 1:
        value = bool(value)
    proto.constants[index] = Constant(new_tag, value)


def replace_instruction(proto: Proto, pc: int, instruction: int):
    """Replace one instruction word without changing code length."""
    if not 0 <= pc < len(proto.code):
        raise IndexError("program counter out of range")
    if not isinstance(instruction, int) or not 0 <= instruction <= 0xFFFFFFFF:
        raise ValueError("instruction must be an unsigned 32-bit integer")
    proto.code[pc] = instruction


def set_instruction_abc(proto: Proto, pc: int, op: int, a: int, b: int, c: int):
    replace_instruction(proto, pc, encode_ABC(op, a, b, c))


def set_instruction_abx(proto: Proto, pc: int, op: int, a: int, bx: int):
    replace_instruction(proto, pc, encode_ABx(op, a, bx))


def set_instruction_asbx(proto: Proto, pc: int, op: int, a: int, sbx: int):
    replace_instruction(proto, pc, encode_AsBx(op, a, sbx))


def _rk_constant_index(value):
    return (value & 0xFF) if value & BITRK else None


def constant_references(proto: Proto):
    """Return {constant_index: [(pc, operand), ...]} for directly used constants."""
    refs = {}
    for pc, inst in enumerate(proto.code):
        op, a, b, c, bx, sbx = decode(inst)
        uses = []
        if op == OP_LOADK:
            uses.append((bx, "Bx"))
        elif op == OP_LOADKX and pc + 1 < len(proto.code):
            xop, xa, xb, xc, xbx, xs = decode(proto.code[pc + 1])
            if xop == OP_EXTRAARG:
                uses.append((xbx, "EXTRAARG"))
        elif op in (OP_GETTABUP, OP_GETTABLE, OP_SETTABUP, OP_SETTABLE,
                    OP_ADD, OP_SUB, OP_MUL, OP_MOD, OP_POW, OP_DIV, OP_IDIV,
                    OP_BAND, OP_BOR, OP_BXOR, OP_SHL, OP_SHR, OP_EQ, OP_LT, OP_LE):
            for operand, label in ((b, "B"), (c, "C")):
                idx = _rk_constant_index(operand)
                if idx is not None:
                    uses.append((idx, label))
        for idx, operand in uses:
            refs.setdefault(idx, []).append((pc, operand))
    return refs


def find_string_references(chunk: Chunk, needle: str, *, case_sensitive=True):
    """Find matching string constants and the bytecode instructions using them."""
    target = needle if case_sensitive else needle.casefold()
    matches = []
    for pid, proto in enumerate(flatten_protos(chunk.main)):
        refs = constant_references(proto)
        for index, constant in enumerate(proto.constants):
            if constant.tag not in (4, 20) or constant.value is None:
                continue
            value = constant.as_str()
            candidate = value if case_sensitive else value.casefold()
            if target in candidate:
                matches.append({
                    "proto": pid,
                    "constant": index,
                    "value": value,
                    "references": refs.get(index, []),
                })
    return matches


def control_flow(proto: Proto):
    """Return a basic control-flow graph as {pc: [successor_pc, ...]}."""
    graph = {}
    n = len(proto.code)
    terminal = {OP_RETURN, OP_TAILCALL}
    unconditional = {OP_JMP, OP_FORPREP}
    conditional_jumps = {OP_FORLOOP, OP_TFORLOOP}
    skip_next = {OP_EQ, OP_LT, OP_LE, OP_TEST, OP_TESTSET, OP_LOADBOOL}
    for pc, inst in enumerate(proto.code):
        op, a, b, c, bx, sbx = decode(inst)
        edges = []
        if op in terminal:
            pass
        elif op in unconditional or op in conditional_jumps:
            target = pc + 1 + sbx
            if 0 <= target < n:
                edges.append(target)
            if op in conditional_jumps and pc + 1 < n:
                edges.append(pc + 1)
        elif op in skip_next:
            if pc + 1 < n:
                edges.append(pc + 1)
            if pc + 2 < n:
                edges.append(pc + 2)
        else:
            if pc + 1 < n:
                edges.append(pc + 1)
        graph[pc] = sorted(set(edges))
    return graph


def disassemble_cfg(proto: Proto):
    """Format control-flow successors for a prototype."""
    graph = control_flow(proto)
    return "\n".join(
        f"  {pc:04d} -> " + (", ".join(f"{dst:04d}" for dst in edges) if edges else "<exit>")
        for pc, edges in graph.items()
    )


def pseudo_decompile_proto(proto: Proto, pid=0):
    """Emit readable register-oriented pseudocode; not a source-level decompiler."""
    out = [f"-- prototype {pid}; register pseudocode (not original Lua source)"]
    if proto.numparams:
        out.append(f"-- parameters: R0 .. R{proto.numparams - 1}")
    for pc, inst in enumerate(proto.code):
        op, a, b, c, bx, sbx = decode(inst)
        name = OPNAMES[op] if op < len(OPNAMES) else f"OP{op}"
        if op == OP_MOVE:
            stmt = f"R{a} = R{b}"
        elif op == OP_LOADK:
            stmt = f"R{a} = {_constant_repr(proto.constants, bx)}"
        elif op == OP_LOADKX:
            stmt = f"R{a} = <constant from following EXTRAARG>"
        elif op == OP_LOADBOOL:
            stmt = f"R{a} = {'true' if b else 'false'}; skip_next={bool(c)}"
        elif op == OP_LOADNIL:
            stmt = f"R{a} .. R{a+b} = nil"
        elif op == OP_GETUPVAL:
            stmt = f"R{a} = UpVal[{b}]"
        elif op == OP_GETTABUP:
            stmt = f"R{a} = UpVal[{b}][{_rk(c, proto.constants)}]"
        elif op == OP_GETTABLE:
            stmt = f"R{a} = R{b}[{_rk(c, proto.constants)}]"
        elif op == OP_SETUPVAL:
            stmt = f"UpVal[{b}] = R{a}"
        elif op == OP_SETTABUP:
            stmt = f"UpVal[{a}][{_rk(b, proto.constants)}] = {_rk(c, proto.constants)}"
        elif op == OP_SETTABLE:
            stmt = f"R{a}[{_rk(b, proto.constants)}] = {_rk(c, proto.constants)}"
        elif op in (OP_ADD, OP_SUB, OP_MUL, OP_MOD, OP_POW, OP_DIV, OP_IDIV,
                    OP_BAND, OP_BOR, OP_BXOR, OP_SHL, OP_SHR):
            symbols = {OP_ADD: "+", OP_SUB: "-", OP_MUL: "*", OP_MOD: "%", OP_POW: "^",
                       OP_DIV: "/", OP_IDIV: "//", OP_BAND: "&", OP_BOR: "|",
                       OP_BXOR: "~", OP_SHL: "<<", OP_SHR: ">>"}
            stmt = f"R{a} = {_rk(b, proto.constants)} {symbols[op]} {_rk(c, proto.constants)}"
        elif op == OP_UNM:
            stmt = f"R{a} = -R{b}"
        elif op == OP_NOT:
            stmt = f"R{a} = not R{b}"
        elif op == OP_LEN:
            stmt = f"R{a} = #R{b}"
        elif op == OP_JMP:
            stmt = f"goto pc_{pc+1+sbx:04d}"
        elif op in (OP_EQ, OP_LT, OP_LE):
            stmt = f"if compare({name}, {_rk(b, proto.constants)}, {_rk(c, proto.constants)}) then skip next"
        elif op == OP_TEST:
            stmt = f"if truthy(R{a}) != {bool(c)} then skip next"
        elif op == OP_TESTSET:
            stmt = f"if truthy(R{b}) == {bool(c)} then R{a} = R{b}"
        elif op == OP_CALL:
            stmt = f"R{a} = call R{a} (B={b}, C={c})"
        elif op == OP_TAILCALL:
            stmt = f"return call R{a} (B={b})"
        elif op == OP_RETURN:
            stmt = f"return R{a} (B={b})"
        elif op == OP_CLOSURE:
            stmt = f"R{a} = closure Proto[{bx}]"
        elif op == OP_VARARG:
            stmt = f"R{a} = vararg (B={b})"
        elif op in (OP_FORLOOP, OP_FORPREP, OP_TFORLOOP):
            stmt = f"{name} A={a}, target=pc_{pc+1+sbx:04d}"
        else:
            stmt = f"{name} A={a} B={b} C={c} Bx={bx}"
        out.append(f"{pc:04d}: {stmt}")
    return "\n".join(out)


def pseudo_decompile_all(chunk: Chunk):
    return "\n\n".join(
        pseudo_decompile_proto(proto, pid)
        for pid, proto in enumerate(flatten_protos(chunk.main))
    )


def export_analysis(chunk: Chunk):
    """Return a JSON-serializable summary of prototypes, strings and CFGs."""
    result = {"version": chunk.version, "endian": "little" if chunk.endian == "<" else "big", "prototypes": []}
    for pid, proto in enumerate(flatten_protos(chunk.main)):
        refs = constant_references(proto)
        constants = []
        for index, constant in enumerate(proto.constants):
            value = constant.as_str() if constant.tag in (4, 20) else constant.value
            constants.append({"index": index, "tag": constant.tag, "value": value,
                              "references": refs.get(index, [])})
        result["prototypes"].append({
            "id": pid, "linedefined": proto.linedefined,
            "lastlinedefined": proto.lastlinedefined,
            "parameters": proto.numparams, "maxstacksize": proto.maxstacksize,
            "instruction_count": len(proto.code), "constants": constants,
            "control_flow": control_flow(proto),
        })
    return result


if __name__ == "__main__":
    import argparse
    import json
    from pathlib import Path

    parser = argparse.ArgumentParser(description="Inspect and analyze Lua 5.3 binary chunks")
    parser.add_argument("input", help="input .luac/.lua binary chunk")
    parser.add_argument("-o", "--output", help="write serialized chunk to this path")
    parser.add_argument("--strings", action="store_true", help="print strings found in the chunk")
    parser.add_argument("--xref", metavar="TEXT", help="find string constants containing TEXT and their bytecode references")
    parser.add_argument("--validate", action="store_true", help="show structural validation findings")
    parser.add_argument("--pseudo", action="store_true", help="emit register-oriented pseudocode")
    parser.add_argument("--cfg", action="store_true", help="print control-flow graph successors")
    parser.add_argument("--json", metavar="PATH", help="write structured analysis JSON")
    args = parser.parse_args()

    raw = Path(args.input).read_bytes()
    chunk = parse(raw)
    if args.pseudo:
        print(pseudo_decompile_all(chunk))
    else:
        print(disassemble_all(chunk))
    if args.strings:
        print("\nstrings:")
        for pid, proto in enumerate(flatten_protos(chunk.main)):
            for value in proto_strings(proto):
                print(f"  [proto {pid}] {value}")
        for value in raw_strings(raw):
            print(f"  [raw] {value}")
    if args.xref is not None:
        print(f"\nstring references for {args.xref!r}:")
        for match in find_string_references(chunk, args.xref):
            print(f"  proto {match['proto']} K[{match['constant']}] {match['value']!r}: {match['references']}")
    if args.cfg:
        print("\ncontrol-flow graphs:")
        for pid, proto in enumerate(flatten_protos(chunk.main)):
            print(f"proto {pid}:\n{disassemble_cfg(proto)}")
    if args.validate:
        findings = validate_chunk(chunk)
        print("\nvalidation:")
        if findings:
            print("\n".join(f"  - {item}" for item in findings))
        else:
            print("  no structural issues found")
    if args.json:
        Path(args.json).write_text(json.dumps(export_analysis(chunk), indent=2, ensure_ascii=False), encoding="utf-8")
    if args.output:
        Path(args.output).write_bytes(dump(chunk))
