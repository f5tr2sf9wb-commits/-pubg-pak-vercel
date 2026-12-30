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
        self.inst_size = 4
        self.lua_int_size = 8
        self.lua_num_size = 8
        self.luac_int = 0x5678
        self.luac_num = 370.5
        self.sizet_size = 8
        self.main = None
        self._end_pos = 0


class _Reader:
    def __init__(self, data, sizet_size=8):
        self.data = data
        self.pos = 0
        self.sizet_size = sizet_size
        self.lua_int_size = 8
        self.lua_num_size = 8

    def read(self, n):
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError(
                f'EOF at offset {self.pos} (need {n} bytes, have {len(self.data) - self.pos})'
            )
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def u8(self):
        return self.read(1)[0]

    def i32(self):
        return struct.unpack('<i', self.read(4))[0]

    def u32(self):
        return struct.unpack('<I', self.read(4))[0]

    def lua_int(self):
        if self.lua_int_size == 8:
            return struct.unpack('<q', self.read(8))[0]
        return struct.unpack('<i', self.read(4))[0]

    def lua_num(self):
        if self.lua_num_size == 8:
            return struct.unpack('<d', self.read(8))[0]
        return struct.unpack('<f', self.read(4))[0]

    def read_sizet(self):
        if self.sizet_size == 8:
            return struct.unpack('<Q', self.read(8))[0]
        return struct.unpack('<I', self.read(4))[0]


class _Writer:
    def __init__(self, chunk):
        self.buf = bytearray()
        self.chunk = chunk

    def raw(self, b):
        self.buf += b

    def u8(self, v):
        self.buf.append(v & 0xFF)

    def i32(self, v):
        self.buf += struct.pack('<i', v)

    def u32(self, v):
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

    def write_sizet(self, v):
        if self.chunk.sizet_size == 8:
            self.buf += struct.pack('<Q', v & 0xFFFFFFFFFFFFFFFF)
        else:
            self.buf += struct.pack('<I', v & 0xFFFFFFFF)


def _read_string(r):
    """Lua 5.3: string size is size_t (4 or 8 bytes); includes trailing NUL."""
    size = r.read_sizet()
    if size == 0:
        return None
    data = r.read(size)
    if data.endswith(b'\x00'):
        data = data[:-1]
    return data


def _write_string(w, s):
    if s is None:
        w.write_sizet(0)
        return
    w.write_sizet(len(s) + 1)
    w.raw(s)
    w.u8(0)


def _read_proto(r):
    p = Proto()
    p.source = _read_string(r)
    p.linedefined = r.i32()
    p.lastlinedefined = r.i32()
    p.numparams = r.u8()
    p.is_vararg = r.u8()
    p.maxstacksize = r.u8()

    n = r.i32()
    if n < 0 or n > 2000000:
        raise ValueError(f'bad code size {n} at offset {r.pos}')
    p.code = [r.u32() for _ in range(n)]

    nk = r.i32()
    if nk < 0 or nk > 2000000:
        raise ValueError(f'bad const count {nk} at offset {r.pos}')
    p.constants = []
    for _ in range(nk):
        t = r.u8()
        if t == 0:
            p.constants.append(Constant(0, None))
        elif t == 1:
            v = r.u8()
            p.constants.append(Constant(1, v != 0))
        elif t == 3:
            p.constants.append(Constant(3, r.lua_num()))
        elif t == 19:
            p.constants.append(Constant(19, r.lua_int()))
        elif t in (4, 20):
            p.constants.append(Constant(t, _read_string(r)))
        else:
            raise ValueError(f'unknown const tag {t} at offset {r.pos}')

    nu = r.i32()
    if nu < 0 or nu > 100000:
        raise ValueError(f'bad upvalue count {nu} at offset {r.pos}')
    p.upvalues = []
    for _ in range(nu):
        instack = r.u8()
        idx = r.u8()
        p.upvalues.append((instack, idx))

    np_ = r.i32()
    if np_ < 0 or np_ > 100000:
        raise ValueError(f'bad proto count {np_} at offset {r.pos}')
    p.protos = [_read_proto(r) for _ in range(np_)]

    nl = r.i32()
    if nl < 0 or nl > 2000000:
        raise ValueError(f'bad lineinfo count {nl} at offset {r.pos}')
    p.lineinfo = r.read(nl) if nl > 0 else b''

    nlv = r.i32()
    if nlv < 0 or nlv > 200000:
        raise ValueError(f'bad locvar count {nlv} at offset {r.pos}')
    p.locvars = []
    for _ in range(nlv):
        vname = _read_string(r)
        startpc = r.i32()
        endpc = r.i32()
        p.locvars.append((vname, startpc, endpc))

    nun = r.i32()
    if nun < 0 or nun > 100000:
        raise ValueError(f'bad upvalue-name count {nun} at offset {r.pos}')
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


def _parse_with(data, sizet_size):
    r = _Reader(data, sizet_size=sizet_size)
    sig = r.read(4)
    if sig != b'\x1bLua':
        raise ValueError('not Lua bytecode')
    version = r.u8()
    if version != 0x53:
        raise ValueError(f'unsupported Lua version {version:#x} (need 0x53)')
    fmt = r.u8()
    luac_data = r.read(6)
    inst_size = r.u8()
    lua_int_size = r.u8()
    lua_num_size = r.u8()
    r.lua_int_size = lua_int_size
    r.lua_num_size = lua_num_size

    ch = Chunk()
    ch.version = version
    ch.format = fmt
    ch.luac_data = luac_data
    ch.inst_size = inst_size
    ch.lua_int_size = lua_int_size
    ch.lua_num_size = lua_num_size
    ch.sizet_size = sizet_size

    if lua_int_size == 8:
        ch.luac_int = struct.unpack('<q', r.read(8))[0]
    else:
        ch.luac_int = struct.unpack('<i', r.read(4))[0]

    if lua_num_size == 8:
        ch.luac_num = struct.unpack('<d', r.read(8))[0]
    else:
        ch.luac_num = struct.unpack('<f', r.read(4))[0]

    ch.main = _read_proto(r)
    ch._end_pos = r.pos
    return ch


def parse(data: bytes) -> Chunk:
    if len(data) < 31 or data[:4] != b'\x1bLua':
        raise ValueError('not Lua bytecode')
    if data[4] != 0x53:
        raise ValueError(f'unsupported Lua version {data[4]:#x} (need 0x53)')
    errs = []
    for sz in (8, 4):
        try:
            return _parse_with(data, sz)
        except Exception as e:
            errs.append(f'sizet={sz}: {e}')
    raise ValueError(' | '.join(errs))


def dump(ch: Chunk) -> bytes:
    w = _Writer(ch)
    w.raw(b'\x1bLua')
    w.u8(ch.version)
    w.u8(ch.format)
    w.raw(ch.luac_data)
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


def flatten_protos(main):
    out = []

    def rec(p):
        out.append(p)
        for sp in p.protos:
            rec(sp)

    rec(main)
    return out


def proto_strings(p):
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
