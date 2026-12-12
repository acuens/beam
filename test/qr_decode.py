"""Independent QR code decoder for the tests (model 2, versions 1-40, byte, numeric
and alphanumeric segments). Written from ISO/IEC 18004 without sharing code or
tables with src/core/beam_qr.c: it reads the format information, unmasks, walks
the codewords, splits the blocks, checks every Reed-Solomon block (all syndromes
zero: no error is corrected, so a wrong module is a failure) and parses the data.

    decode(matrix) -> bytes      matrix: list of rows, 1 = dark, quiet zone stripped
"""

# Error correction codewords per block and block groups (count, data codewords),
# from ISO/IEC 18004 table 9, levels L and M, versions 1-10.
EC_TABLE = {
    ("L", 1): (7, [(1, 19)]), ("M", 1): (10, [(1, 16)]),
    ("L", 2): (10, [(1, 34)]), ("M", 2): (16, [(1, 28)]),
    ("L", 3): (15, [(1, 55)]), ("M", 3): (26, [(1, 44)]),
    ("L", 4): (20, [(1, 80)]), ("M", 4): (18, [(2, 32)]),
    ("L", 5): (26, [(1, 108)]), ("M", 5): (24, [(2, 43)]),
    ("L", 6): (18, [(2, 68)]), ("M", 6): (16, [(4, 27)]),
    ("L", 7): (20, [(2, 78)]), ("M", 7): (18, [(4, 31)]),
    ("L", 8): (24, [(2, 97)]), ("M", 8): (22, [(2, 38), (2, 39)]),
    ("L", 9): (30, [(2, 116)]), ("M", 9): (22, [(3, 36), (2, 37)]),
    ("L", 10): (18, [(2, 68), (2, 69)]), ("M", 10): (26, [(4, 43), (1, 44)]),
}
ALIGN = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
         7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50]}
LEVELS = {0b01: "L", 0b00: "M", 0b11: "Q", 0b10: "H"}
ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"


class QRError(Exception):
    pass


def _bch_format(data5):
    v = data5 << 10
    for i in range(14, 9, -1):
        if v >> i & 1:
            v ^= 0b10100110111 << (i - 10)
    return ((data5 << 10) | v) ^ 0b101010000010010


VALID_FORMATS = {_bch_format(d): d for d in range(32)}


def _closest_format(bits):
    best = min(VALID_FORMATS, key=lambda f: bin(f ^ bits).count("1"))
    if bin(best ^ bits).count("1") > 3:
        raise QRError("format information unreadable")
    return VALID_FORMATS[best]


def read_format(m):
    n = len(m)
    # copy 1, around the top-left finder: bit 14 first
    seq1 = [(8, c) for c in (0, 1, 2, 3, 4, 5, 7, 8)] + [(r, 8) for r in (7, 5, 4, 3, 2, 1, 0)]
    a = 0
    for r, c in seq1:
        a = (a << 1) | m[r][c]
    # copy 2: bits 14..8 down the left column from the bottom, then 7..0 along row 8
    seq2 = [(n - 1 - i, 8) for i in range(7)] + [(8, n - 8 + i) for i in range(8)]
    b = 0
    for r, c in seq2:
        b = (b << 1) | m[r][c]
    try:
        d = _closest_format(a)
    except QRError:
        d = _closest_format(b)
    return LEVELS[d >> 3], d & 7


def function_map(version):
    n = 17 + 4 * version
    f = [[False] * n for _ in range(n)]

    def box(r0, c0, h, w):
        for r in range(max(r0, 0), min(r0 + h, n)):
            for c in range(max(c0, 0), min(c0 + w, n)):
                f[r][c] = True

    box(0, 0, 9, 9)          # finder, separator, format
    box(0, n - 8, 9, 8)
    box(n - 8, 0, 8, 9)
    box(6, 0, 1, n)          # timing
    box(0, 6, n, 1)
    centers = ALIGN[version]
    for r in centers:
        for c in centers:
            if (r, c) in ((6, 6), (6, centers[-1]), (centers[-1], 6)):
                continue
            box(r - 2, c - 2, 5, 5)
    if version >= 7:
        box(0, n - 11, 6, 3)
        box(n - 11, 0, 3, 6)
    return f


MASKS = [
    lambda r, c: (r + c) % 2 == 0,
    lambda r, c: r % 2 == 0,
    lambda r, c: c % 3 == 0,
    lambda r, c: (r + c) % 3 == 0,
    lambda r, c: (r // 2 + c // 3) % 2 == 0,
    lambda r, c: (r * c) % 2 + (r * c) % 3 == 0,
    lambda r, c: ((r * c) % 2 + (r * c) % 3) % 2 == 0,
    lambda r, c: ((r + c) % 2 + (r * c) % 3) % 2 == 0,
]


def read_codewords(m, version, mask):
    n = len(m)
    f = function_map(version)
    bits = []
    col = n - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(n - 1, -1, -1) if upward else range(n)
        for r in rows:
            for c in (col, col - 1):
                if not f[r][c]:
                    bits.append(m[r][c] ^ (1 if MASKS[mask](r, c) else 0))
        upward = not upward
        col -= 2
    return [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits) - 7, 8)]


# GF(256), primitive polynomial x^8 + x^4 + x^3 + x^2 + 1
EXP = [0] * 512
LOG = [0] * 256
_x = 1
for _i in range(255):
    EXP[_i] = _x
    LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    EXP[_i] = EXP[_i - 255]


def rs_ok(block, ec):
    """block = data + ec codewords; all syndromes (values at alpha^0 .. alpha^(ec-1)) zero."""
    for j in range(ec):
        s = 0
        for b in block:  # Horner, highest degree first
            s = (EXP[LOG[s] + j] if s else 0) ^ b
        if s:
            return False
    return True


def deinterleave(cw, version, level):
    ec, groups = EC_TABLE[(level, version)]
    sizes = [d for count, d in groups for _ in range(count)]
    nb = len(sizes)
    blocks = [[] for _ in range(nb)]
    i = 0
    for k in range(max(sizes)):
        for b in range(nb):
            if k < sizes[b]:
                blocks[b].append(cw[i])
                i += 1
    for k in range(ec):
        for b in range(nb):
            blocks[b].append(cw[i])
            i += 1
    data = []
    for b in range(nb):
        if not rs_ok(blocks[b], ec):
            raise QRError(f"Reed-Solomon check failed in block {b}")
        data += blocks[b][:sizes[b]]
    return data


def parse_segments(data, version):
    bits = "".join(f"{b:08b}" for b in data)
    pos = 0
    out = bytearray()

    def take(n):
        nonlocal pos
        if pos + n > len(bits):
            raise QRError("segment runs past the data")
        v = int(bits[pos:pos + n], 2)
        pos += n
        return v

    while pos + 4 <= len(bits):
        mode = take(4)
        if mode == 0:
            break
        if mode == 0b0100:
            n = take(8 if version < 10 else 16)
            out += bytes(take(8) for _ in range(n))
        elif mode == 0b0001:
            n = take(10 if version < 10 else 12)
            while n >= 3:
                out += b"%03d" % take(10)
                n -= 3
            if n == 2:
                out += b"%02d" % take(7)
            elif n == 1:
                out += b"%d" % take(4)
        elif mode == 0b0010:
            n = take(9 if version < 10 else 11)
            while n >= 2:
                v = take(11)
                out += (ALNUM[v // 45] + ALNUM[v % 45]).encode()
                n -= 2
            if n:
                out += ALNUM[take(6)].encode()
        else:
            raise QRError(f"unsupported mode {mode:04b}")
    return bytes(out)


def decode(m):
    n = len(m)
    if n < 21 or (n - 17) % 4 or any(len(row) != n for row in m):
        raise QRError(f"not a QR symbol size: {n}")
    version = (n - 17) // 4
    if version not in ALIGN:
        raise QRError(f"version {version} is outside this decoder's tables")
    for r0, c0 in ((0, 0), (0, n - 7), (n - 7, 0)):
        for r in range(7):
            for c in range(7):
                ring = r in (0, 6) or c in (0, 6)
                core = 2 <= r <= 4 and 2 <= c <= 4
                if m[r0 + r][c0 + c] != (1 if ring or core else 0):
                    raise QRError("finder pattern damaged")
    level, mask = read_format(m)
    if level not in ("L", "M"):
        raise QRError(f"level {level} is outside this decoder's tables")
    cw = read_codewords(m, version, mask)
    ec, groups = EC_TABLE[(level, version)]
    total = sum(c * d for c, d in groups) + ec * sum(c for c, _ in groups)
    if len(cw) < total:
        raise QRError("too few codewords")
    data = deinterleave(cw[:total], version, level)
    return parse_segments(data, version)


def info(m):
    n = len(m)
    level, mask = read_format(m)
    return {"version": (n - 17) // 4, "level": level, "mask": mask}
