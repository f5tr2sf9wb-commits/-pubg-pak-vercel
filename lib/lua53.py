# lib/lua53.py
import struct

OPNAMES = [
    'MOVE', 'LOADK', 'LOADKX', 'LOADBOOL', 'LOADNIL', 'GETUPVAL',
    'GETTABUP', 'GETTABLE', 'SETTABUP', 'SETTABLE', 'NEWTABLE', 'SELF',
    'ADD', 'SUB', 'MUL', 'MOD', 'POW', 'DIV', 'IDIV', 'BAND', 'BOR',
    'BXOR', 'SHL', 'SHR', 'UNM', 'BNOT', 'NOT', 'LEN', 'CONCAT', 'JMP',
    'EQ', 'LT', 'LE', 'TEST', 'TESTSET', 'CALL', 'TAILCALL', 'RETURN',
    'FORLOOP', 'FORPREP', 'TFORCALL', 'TFORLOOP', 'SETLIST', 'CLOSURE',
    'VARARG', 'EXTRAARG'
]

OP_MOVE = 0
OP_LOADK = 1
OP_LOADBOOL = 3
OP_JMP = 29
OP_EQ = 30
OP_LT = 31
OP_LE = 32
OP_TEST = 33
OP_TESTSET = 34
OP_CALL = 35
OP_RETURN = 37
OP_FORLOOP = 38
OP_FORPREP = 39
OP_TFORLOOP = 41

MAXARG_sBx = 131071


def decode(inst):
    op = inst & 0x3F
    A = (inst >> 6) & 0xFF
    C = (inst >> 14) & 0x1FF
    B = (inst >> 23) & 0x1FF
    Bx = (inst >> 14) & 0x3FFFF
    sBx = Bx - MAXARG_sBx
    return op, A, B, C, Bx, sBx


def encode_ABC(op, A, B, C):
    return (op & 0x3F) | ((A & 0xFF) << 6) | ((C & 0x1FF) << 14) | ((B & 0x1FF) << 23)


def encode_AsBx(op, A, sBx):
    return (op & 0x3F) | ((A & 0xFF) << 6) | (((sBx + MAXARG_sBx) & 0x3FFFF) << 14)


class Constant:
    def __init__(self, tag, value):
        self.tag = tag
        self.value = value

    def as_str(self):
        if self.tag == 0:
            return None
        if self.tag == 1:
            return bool(self.value)
        if self.tag == 3 or self.tag == 19:
            return self.value
        if self.tag in (4, 20):
            if self.value is None:
                return None
            b = self.value
            if b.endswith(b'\x00'):
                b = b[:-1]
            return b.decode('utf-8', errors='replace')
        return self.value


class Proto:
    def __init__(self):
        self.source = None
        self.linedefined = 0
        self.lastlinedefined = 0
        self.numparams = 0
        self.is_vararg = 0
        self.maxstacksize = 0
        self.code = []
        self.constants = []
        self.upvalues = []
        self.protos = []
        self.lineinfo = b''
        self.locvars = []
        self.upvalue_names = []


class Chunk:
    def __init__(self):
        self.version = 0x53
        self.format = 0
        self.luac_data = b'\x19\x93\r\n\x1a\n'
        self.int_size = 4
        self.size_t_size = 8
        self.inst_size = 4
        self.lua_int_size = 8
        self.lua_num_size = 8
        self.luac_int = 0x5678
        self.luac_num = 370.5
        self.main = None


class _Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0
        self.size_t_size = 8
        self.int_size = 4
        self.lua_int_size = 8
        self.lua_num_size = 8

    def read(self, n):
        if self.pos + n > len(self.data):
            raise ValueError('EOF')
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def u8(self):
        return self.read(1)[0]

    def u32(self):
        return struct.unpack('<I', self.read(4))[0]

    def i32(self):
        return struct.unpack('<i', self.read(4))[0]

    def size_t(self):
        if self.size_t_size == 8:
            return struct.unpack('<Q', self.read(8))[0]
        if self.size_t_size == 4:
            return struct.unpack('<I', self.read(4))[0]
        raise ValueError('bad size_t')

    def lua_int(self):
        if self.lua_int_size == 8:
            return struct.unpack('<q', self.read(8))[0]
        return struct.unpack('<i', self.read(4))[0]

    def lua_num(self):
        if self.lua_num_size == 8:
            return struct.unpack('<d', self.read(8))[0]
        return struct.unpack('<f', self.read(4))[0]


class _Writer:
    def __init__(self, chunk):
        self.buf = bytearray()
        self.chunk = chunk

    def raw(self, b):
        self.buf += b

    def u8(self, v):
        self.buf.append(v & 0xFF)

    def u32(self, v):
        self.buf += struct.pack('<I', v & 0xFFFFFFFF)

    def i32(self, v):
        self.buf += struct.pack('<i', v)

    def size_t(self, v):
        if self.chunk.size_t_size == 8:
            self.buf += struct.pack('<Q', v & 0xFFFFFFFFFFFFFFFF)
        else:
            self.buf += struct.pack('<I', v & 0xFFFFFFFF)

    def lua_int(self, v):
        if self.chunk.lua_int_size == 8:
            self.buf += struct.pack('<q', v)
        else:
            self.buf += struct.pack('<i', v)

    def lua_num(self, v):
        if self.chunk.lua_num_size == 8:
            self.buf += struct.pack('<d', v)
        else:
            self.buf += struct.pack('<f', v)


def _read_string(r):
    """Lua 5.3: 1-byte size; 0xFF means size_t follows; size includes trailing NUL."""
    b = r.u8()
    if b == 0xFF:
        size = r.size_t()
    else:
        size = b
    if size == 0:
        return None
    size -= 1
    return r.read(size)


def _write_string(w, s):
    if s is None:
        w.u8(0)
        return
    size = len(s) + 1
    if size < 0xFF:
        w.u8(size)
    else:
        w.u8(0xFF)
        w.size_t(size)
    w.raw(s)


def _read_proto(r):
    p = Proto()
    p.source = _read_string(r)
    p.linedefined = r.i32()
    p.lastlinedefined = r.i32()
    p.numparams = r.u8()
    p.is_vararg = r.u8()
    p.maxstacksize = r.u8()

    n = r.i32()
    p.code = [r.u32() for _ in range(n)]

    nk = r.i32()
    p.constants = []
    for _ in range(nk):
        t = r.u8()
        if t == 0:
            p.constants.append(Constant(0, None))
        elif t == 1:
            v = r.u8()
            p.constants.append(Constant(1, v != 0))
        elif t == 3:
            v = r.lua_num()
            p.constants.append(Constant(3, v))
        elif t == 19:
            v = r.lua_int()
            p.constants.append(Constant(19, v))
        elif t in (4, 20):
            v = _read_string(r)
            p.constants.append(Constant(t, v))
        else:
            raise ValueError(f'unknown const tag {t}')

    nu = r.i32()
    p.upvalues = []
    for _ in range(nu):
        instack = r.u8()
        idx = r.u8()
        p.upvalues.append((instack, idx))

    np_ = r.i32()
    p.protos = [_read_proto(r) for _ in range(np_)]

    nl = r.i32()
    p.lineinfo = r.read(nl) if nl > 0 else b''

    nlv = r.i32()
    p.locvars = []
    for _ in range(nlv):
        vname = _read_string(r)
        startpc = r.i32()
        endpc = r.i32()
        p.locvars.append((vname, startpc, endpc))

    nun = r.i32()
    p.upvalue_names = [_read_string(r) for _ in range(nun)]
    return p


def _write_proto(w, p):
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
            pass
        elif c.tag == 1:
            w.u8(1 if c.value else 0)
        elif c.tag == 3:
            w.lua_num(c.value)
        elif c.tag == 19:
            w.lua_int(c.value)
        elif c.tag in (4, 20):
            _write_string(w, c.value)
        else:
            raise ValueError(f'bad tag {c.tag}')

    w.i32(len(p.upvalues))
    for instack, idx in p.upvalues:
        w.u8(instack)
        w.u8(idx)

    w.i32(len(p.protos))
    for sp in p.protos:
        _write_proto(w, sp)

    w.i32(len(p.lineinfo))
    w.raw(p.lineinfo)

    w.i32(len(p.locvars))
    for vname, spc, epc in p.locvars:
        _write_string(w, vname)
        w.i32(spc)
        w.i32(epc)

    w.i32(len(p.upvalue_names))
    for un in p.upvalue_names:
        _write_string(w, un)


def parse(data: bytes) -> Chunk:
    if len(data) < 34 or data[:4] != b'\x1bLua':
        raise ValueError('not Lua bytecode')
    if data[4] != 0x53:
        raise ValueError(f'unsupported Lua version {data[4]:#x} (need 0x53)')
    r = _Reader(data)
    r.read(4)
    ch = Chunk()
    ch.version = r.u8()
    ch.format = r.u8()
    ch.luac_data = r.read(6)
    ch.int_size = r.u8()
    ch.size_t_size = r.u8()
    ch.inst_size = r.u8()
    ch.lua_int_size = r.u8()
    ch.lua_num_size = r.u8()
    r.size_t_size = ch.size_t_size
    r.int_size = ch.int_size
    r.lua_int_size = ch.lua_int_size
    r.lua_num_size = ch.lua_num_size
    if ch.lua_int_size == 8:
        ch.luac_int = struct.unpack('<q', r.read(8))[0]
    else:
        ch.luac_int = struct.unpack('<i', r.read(4))[0]
    if ch.lua_num_size == 8:
        ch.luac_num = struct.unpack('<d', r.read(8))[0]
    else:
        ch.luac_num = struct.unpack('<f', r.read(4))[0]
    ch.main = _read_proto(r)
    return ch


def dump(ch: Chunk) -> bytes:
    w = _Writer(ch)
    w.raw(b'\x1bLua')
    w.u8(ch.version)
    w.u8(ch.format)
    w.raw(ch.luac_data)
    w.u8(ch.int_size)
    w.u8(ch.size_t_size)
    w.u8(ch.inst_size)
    w.u8(ch.lua_int_size)
    w.u8(ch.lua_num_size)
    if ch.lua_int_size == 8:
        w.raw(struct.pack('<q', ch.luac_int))
    else:
        w.raw(struct.pack('<i', ch.luac_int))
    if ch.lua_num_size == 8:
        w.raw(struct.pack('<d', ch.luac_num))
    else:
        w.raw(struct.pack('<f', ch.luac_num))
    _write_proto(w, ch.main)
    return bytes(w.buf)


def flatten_protos(main: Proto):
    out = []

    def rec(p):
        out.append(p)
        for sp in p.protos:
            rec(sp)

    rec(main)
    return out


def proto_strings(p: Proto):
    out = []
    for c in p.constants:
        if c.tag in (4, 20):
            s = c.as_str()
            if s:
                out.append(s)
    for vname, _, _ in p.locvars:
        if vname:
            b = vname[:-1] if vname.endswith(b'\x00') else vname
            try:
                out.append(b.decode('utf-8', errors='replace'))
            except Exception:
                pass
    for un in p.upvalue_names:
        if un:
            b = un[:-1] if un.endswith(b'\x00') else un
            try:
                out.append(b.decode('utf-8', errors='replace'))
            except Exception:
                pass
    return out


def disassemble_all(ch: Chunk) -> str:
    protos = flatten_protos(ch.main)
    out = []
    for pid, p in enumerate(protos):
        out.append(
            f"=== Proto #{pid} lines {p.linedefined}..{p.lastlinedefined} "
            f"params={p.numparams} vararg={p.is_vararg} stack={p.maxstacksize} ==="
        )
        if p.constants:
            out.append("constants:")
            for ki, c in enumerate(p.constants):
                val = c.as_str()
                if c.tag in (4, 20):
                    out.append(f"  K[{ki}] STR {val!r}")
                else:
                    out.append(f"  K[{ki}] tag={c.tag} {val!r}")
        if p.protos:
            out.append(f"subprotos: {len(p.protos)}")
        out.append("code:")
        for pc, inst in enumerate(p.code):
            op, A, B, C, Bx, sBx = decode(inst)
            name = OPNAMES[op] if op < len(OPNAMES) else f'OP{op}'
            if op in (OP_JMP, OP_FORLOOP, OP_FORPREP, OP_TFORLOOP):
                target = pc + 1 + sBx
                out.append(f"  {pc:04d} {name:10s} A={A} sBx={sBx} -> {target}")
            elif op in (OP_EQ, OP_LT, OP_LE, OP_TEST, OP_TESTSET):
                bstr = f"K[{B-256}]" if B >= 256 and B - 256 < len(p.constants) else f"R{B}"
                cstr = f"K[{C-256}]" if C >= 256 and C - 256 < len(p.constants) else f"R{C}"
                out.append(f"  {pc:04d} {name:10s} A={A} B={bstr} C={cstr}")
            elif op == OP_LOADK:
                kval = p.constants[Bx].as_str() if 0 <= Bx < len(p.constants) else None
                out.append(f"  {pc:04d} {name:10s} A={A} K[{Bx}]={kval!r}")
            else:
                out.append(f"  {pc:04d} {name:10s} A={A} B={B} C={C}")
        out.append("")
    return '\n'.join(out)
