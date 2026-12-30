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
        self.lineinfo = []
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
        self.sizeupvalues = 0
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
        b = self.data[self.pos:self.pos + n]
        if len(b) != n:
            raise ValueError('EOF')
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
    n = r.size_t()
    if n == 0:
        return None
    return r.read(n)


def _write_string(w, s):
    if s is None:
        w.size_t(0)
    else:
        w.size_t(len(s))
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

    # debug
    nl = r.i32()
    p.lineinfo = [r.i32() for _ in range(nl)]

    nlv = r.i32()
    p.locvars = []
    for _ in range(nlv):
        vname = _read_string(r)
        startpc = r.i32()
        endpc = r.i32()
        p.locvars.append((vname, startpc, endpc))

    nun = r.i32()
    p.up
