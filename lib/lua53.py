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
        if self.tag in (3, 19):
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
        self.int_sz = 8
        self.num_sz = 8
        self.str_mode = 'u32'
        self.line_mode = 'bytes'
        self.luac_int = 0x5678
        self.luac_num = 370.5
        self.main = None


class _Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def read(self, n):
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError(f'EOF at {self.pos} need {n} have {len(self.data) - self.pos}')
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def u8(self):
        return self.read(1)[0]

    def u32(self):
        return struct.unpack('<I', self.read(4))[0]

    def i32(self):
        return struct.unpack('<i', self.read(4))[0]

    def u64(self):
        return struct.unpack('<Q', self.read(8))[0]

    def read_int(self, sz):
        if sz == 8:
            return struct.unpack('<q', self.read(8))[0]
        return struct.unpack('<i', self.read(4))[0]

    def read_num(self, sz):
        if sz == 8:
            return struct.unpack('<d', self.read(8))[0]
        return struct.unpack('<f', self.read(4))[0]


class _Writer:
    def __init__(self, ch):
        self.buf = bytearray()
        self.ch = ch

    def raw(self, b):
        self.buf += b

    def u8(self, v):
        self.buf.append(v & 0xFF)

    def u32(self, v):
        self.buf += struct.pack('<I', v & 0xFFFFFFFF)

    def i32(self, v):
        self.buf += struct.pack('<i', v)

    def u64(self, v):
        self.buf += struct.pack('<Q', v & 0xFFFFFFFFFFFFFFFF)

    def write_int(self, v, sz):
        if sz == 8:
            self.buf += struct.pack('<q', v)
        else:
            self.buf += struct.pack('<i', v)

    def write_num(self, v, sz):
        if sz == 8:
            self.buf += struct.pack('<d', v)
        else:
            self.buf += struct.pack('<f', v)


def _read_string(r, mode):
    if mode == 'lua53':
        b = r.u8()
        if b == 0xFF:
            size = r.u32()
        else:
            size = b
    elif mode == 'u8':
        size = r.u8()
    elif mode == 'u32':
        size = r.u32()
    elif mode == 'u64':
        size = r.u64()
    elif mode == 'u16':
        size = struct.unpack('<H', r.read(2))[0]
    else:
        raise ValueError('bad str mode')

    if size == 0:
        return None
    if size > len(r.data) - r.pos + 1:
        raise ValueError(f'bad string len {size} at {r.pos}')
    size -= 1
    return r.read(size)


def _write_string(w, s, mode):
    if s is None:
        if mode in ('lua53', 'u8'):
            w.u8(0)
        elif mode == 'u16':
            w.raw(struct.pack('<H', 0))
        elif mode == 'u32':
            w.u32(0)
        elif mode == 'u64':
            w.u64(0)
        return
    size = len(s) + 1
    if mode == 'lua53':
        if size < 0xFF:
            w.u8(size)
        else:
            w.u8(0xFF)
            w.u32(size)
    elif mode == 'u8':
        if size > 0xFE:
            raise ValueError('str too long u8')
        w.u8(size)
    elif mode == 'u16':
        w.raw(struct.pack('<H', size))
    elif mode == 'u32':
        w.u32(size)
    elif mode == 'u64':
        w.u64(size)
    w.raw(s)


def _read_proto(r, ch):
    p = Proto()
    p.source = _read_string(r, ch.str_mode)
    p.linedefined = r.i32()
    p.lastlinedefined = r.i32()
    if p.linedefined < 0 or p.lastlinedefined < 0 or p.lastlinedefined < p.linedefined or p.lastlinedefined > 10_000_000:
        raise ValueError(f'bad line range {p.linedefined}..{p.lastlinedefined} at {r.pos}')
    p.numparams = r.u8()
    p.is_vararg = r.u8()
    p.maxstacksize = r.u8()
    if p.numparams > 250 or p.maxstacksize > 250 or p.maxstacksize < 2:
        raise ValueError(f'bad proto params {p.numparams}/{p.maxstacksize}')

    n = r.i32()
    if n < 0 or n > 2_000_000:
        raise ValueError(f'bad code size {n} at {r.pos}')
    p.code = [r.u32() for _ in range(n)]

    nk = r.i32()
    if nk < 0 or nk > 2_000_000:
        raise ValueError(f'bad const count {nk}')
    p.constants = []
    for _ in range(nk):
        t = r.u8()
        if t == 0:
            p.constants.append(Constant(0, None))
        elif t == 1:
            p.constants.append(Constant(1, r.u8() != 0))
        elif t == 3:
            p.constants.append(Constant(3, r.read_num(ch.num_sz)))
        elif t == 19:
            p.constants.append(Constant(19, r.read_int(ch.int_sz)))
        elif t in (4, 20):
            p.constants.append(Constant(t, _read_string(r, ch.str_mode)))
        else:
            raise ValueError(f'unknown const tag {t} at {r.pos}')

    nu = r.i32()
    if nu < 0 or nu > 100_000:
        raise ValueError(f'bad upvalue count {nu}')
    p.upvalues = [(r.u8(), r.u8()) for _ in range(nu)]

    np_ = r.i32()
    if np_ < 0 or np_ > 100_000:
        raise ValueError(f'bad proto count {np_}')
    p.protos = [_read_proto(r, ch) for _ in range(np_)]

    nl = r.i32()
    if nl < 0 or nl > 2_000_000:
        raise ValueError(f'bad lineinfo count {nl}')
    if ch.line_mode == 'bytes':
        p.lineinfo = r.read(nl) if nl > 0 else b''
    else:
        p.lineinfo = r.read(nl * 4) if nl > 0 else b''

    nlv = r.i32()
    if nlv < 0 or nlv > 200_000:
        raise ValueError(f'bad locvar count {nlv}')
    p.locvars = []
    for _ in range(nlv):
        vname = _read_string(r, ch.str_mode)
        spc = r.i32()
        epc = r.i32()
        p.locvars.append((vname, spc, epc))

    nun = r.i32()
    if nun < 0 or nun > 100_000:
        raise ValueError(f'bad upvalname count {nun}')
    p.upvalue_names = [_read_string(r, ch.str_mode) for _ in range(nun)]
    return p


def _write_proto(w, p, ch):
    _write_string(w, p.source, ch.str_mode)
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
            w.write_num(c.value, ch.num_sz)
        elif c.tag == 19:
            w.write_int(c.value, ch.int_sz)
        elif c.tag in (4, 20):
            _write_string(w, c.value, ch.str_mode)
        else:
            raise ValueError(f'bad tag {c.tag}')

    w.i32(len(p.upvalues))
    for a, b in p.upvalues:
        w.u8(a)
        w.u8(b)

    w.i32(len(p.protos))
    for sp in p.protos:
        _write_proto(w, sp, ch)

    if ch.line_mode == 'bytes':
        w.i32(len(p.lineinfo))
    else:
        w.i32(len(p.lineinfo) // 4)
    w.raw(p.lineinfo)

    w.i32(len(p.locvars))
    for vname, spc, epc in p.locvars:
        _write_string(w, vname, ch.str_mode)
        w.i32(spc)
        w.i32(epc)

    w.i32(len(p.upvalue_names))
    for un in p.upvalue_names:
        _write_string(w, un, ch.str_mode)


def _try_parse(data, header_end, int_sz, num_sz, str_mode, line_mode):
    if header_end >= len(data):
        raise ValueError('header end past EOF')
    r = _Reader(data)
    r.pos = header_end
    ch = Chunk()
    ch.int_sz = int_sz
    ch.num_sz = num_sz
    ch.str_mode = str_mode
    ch.line_mode = line_mode
    ch.main = _read_proto(r, ch)
    if r.pos != len(data):
        raise ValueError(f'leftover {len(data) - r.pos} bytes at end')
    return ch


def parse(data: bytes) -> Chunk:
    if len(data) < 31 or data[:4] != b'\x1bLua':
        raise ValueError('not Lua bytecode')
    if data[4] != 0x53:
        raise ValueError(f'unsupported Lua version {data[4]:#x} (need 0x53)')

    h_inst = data[12]
    h_int = data[13]
    h_num = data[14]

    size_pairs = []
    if h_int in (4, 8) and h_num in (4, 8) and h_inst == 4:
        size_pairs.append((h_int, h_num))
    for pair in ((8, 8), (4, 8), (8, 4), (4, 4)):
        if pair not in size_pairs:
            size_pairs.append(pair)

    str_modes = ('u32', 'u64', 'lua53', 'u8', 'u16')
    line_modes = ('bytes', 'i32')

    errors = []
    for int_sz, num_sz in size_pairs:
        base = 15 + int_sz + num_sz
        for skip in range(0, 13):
            header_end = base + skip
            for sm in str_modes:
                for lm in line_modes:
                    try:
                        ch = _try_parse(data, header_end, int_sz, num_sz, sm, lm)
                        return ch
                    except Exception as e:
                        errors.append(f'{int_sz}/{num_sz}/skip{skip}/{sm}/{lm}: {e}')

    raise ValueError('parse failed | ' + ' | '.join(errors[:12]))


def dump(ch: Chunk) -> bytes:
    w = _Writer(ch)
    w.raw(b'\x1bLua')
    w.u8(ch.version)
    w.u8(ch.format)
    w.raw(ch.luac_data)
    w.u8(ch.inst_size)
    w.u8(ch.int_sz)
    w.u8(ch.num_sz)
    w.write_int(ch.luac_int, ch.int_sz)
    w.write_num(ch.luac_num, ch.num_sz)
    _write_proto(w, ch.main, ch)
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


def raw_strings(data: bytes):
    out = []
    cur = bytearray()
    for b in data:
        if 32 <= b < 127 or b >= 0x80:
            cur.append(b)
        else:
            if len(cur) >= 4:
                try:
                    out.append(cur.decode('utf-8', errors='replace'))
                except Exception:
                    pass
            cur = bytearray()
    if len(cur) >= 4:
        try:
            out.append(cur.decode('utf-8', errors='replace'))
        except Exception:
            pass
    seen = set()
    res = []
    for s in out:
        if s not in seen:
            seen.add(s)
            res.append(s)
    return res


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
