"""MD4 from the RFC 1320 text, no libraries. Used by s7c55.

Word order: little-endian 32-bit words, message block = 16 words.
"""

M32 = 0xFFFFFFFF


def _lrot(x, n):
    x &= M32
    return ((x << n) | (x >> (32 - n))) & M32


def _rrot(x, n):
    x &= M32
    return ((x >> n) | (x << (32 - n))) & M32


F = lambda x, y, z: (x & y) | (~x & z)
G = lambda x, y, z: (x & y) | (x & z) | (y & z)
H = lambda x, y, z: x ^ y ^ z


def compress(state, block):
    """One MD4 compression: state = (A,B,C,D), block = 16 words."""
    a, b, c, d = state
    x = block
    # round 1: a=x0,d=x1,c=x2,b=x3 then step by 4; shifts 3,7,11,19
    for i in (0, 4, 8, 12):
        a = _lrot(a + F(b, c, d) + x[i], 3)
        d = _lrot(d + F(a, b, c) + x[i + 1], 7)
        c = _lrot(c + F(d, a, b) + x[i + 2], 11)
        b = _lrot(b + F(c, d, a) + x[i + 3], 19)
    # round 2: shifts 3,5,9,13
    for i in range(4):
        a = _lrot(a + G(b, c, d) + x[i] + 0x5A827999, 3)
        d = _lrot(d + G(a, b, c) + x[i + 4] + 0x5A827999, 5)
        c = _lrot(c + G(d, a, b) + x[i + 8] + 0x5A827999, 9)
        b = _lrot(b + G(c, d, a) + x[i + 12] + 0x5A827999, 13)
    # round 3: word order 0,8,4,12 / 2,10,6,14 / 1,9,5,13 / 3,11,7,15; shifts 3,9,11,15
    for i in (0, 2, 1, 3):
        a = _lrot(a + H(b, c, d) + x[i] + 0x6ED9EBA1, 3)
        d = _lrot(d + H(a, b, c) + x[i + 8] + 0x6ED9EBA1, 9)
        c = _lrot(c + H(d, a, b) + x[i + 4] + 0x6ED9EBA1, 11)
        b = _lrot(b + H(c, d, a) + x[i + 12] + 0x6ED9EBA1, 15)
    return ((state[0] + a) & M32, (state[1] + b) & M32,
            (state[2] + c) & M32, (state[3] + d) & M32)


def pad(msg):
    """MD4 padding: 0x80, zeros to 56 mod 64, then 64-bit LE bit length."""
    ml = len(msg)
    bits = (ml * 8) & 0xFFFFFFFFFFFFFFFF
    msg = msg + b"\x80"
    msg += b"\x00" * ((56 - len(msg)) % 64)
    msg += bits.to_bytes(8, "little")
    return msg


IV = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)


def digest(msg):
    state = IV
    p = pad(msg)
    for i in range(0, len(p), 64):
        block = [int.from_bytes(p[i + 4 * j:i + 4 * j + 4], "little")
                 for j in range(16)]
        state = compress(state, block)
    return b"".join(w.to_bytes(4, "little") for w in state)
