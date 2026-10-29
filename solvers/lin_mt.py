#!/usr/bin/env python3
"""MT19937 as a linear map over GF(2).

Purpose: build the equations that tie a truncated output stream back to the
initial 624-word state. Every operation MT does to a word (twist, temper) is
XOR, shift and AND-with-constant, so each output bit is a linear combination
of the 19968 state bits.

A word is represented as a list of 32 masks. masks[b] is an int whose set bits
name the unknown initial-state bits that word's bit b is the XOR of.
Unknown bit index for word i, bit b is (i*32 + b).
"""

N = 624
M = 397
MATRIX_A = 0x9908B0DF
UPPER = 0x80000000
LOWER = 0x7FFFFFFF
MASK = 0xFFFFFFFF
NBITS = N * 32


def ident_words():
    """Unknown-state words: word i bit b is unknown bit i*32+b."""
    return [[1 << (i * 32 + b) for b in range(32)] for i in range(N)]


def twist_mask(words):
    """In-place twist on masks, mirroring mt19937ar order exactly."""
    for i in range(N):
        a = words[i]
        b = words[(i + 1) % N]
        c = words[(i + M) % N]
        # y = (mt[i] & UPPER) | (mt[i+1] & LOWER); only bit 31 is "upper"
        y31 = a[31]
        ylow = b[0:31]
        # y >> 1: bit b of (y>>1) is bit b+1 of y
        new = list(c)
        for bi in range(31):
            new[bi] ^= ylow[bi + 1] if bi + 1 < 31 else y31
        new[31] ^= 0
        # conditional xor of MATRIX_A when y is odd: y's lsb is ylow[0]
        lb = ylow[0]
        for bi in range(32):
            if (MATRIX_A >> bi) & 1:
                new[bi] ^= lb
        words[i] = new
    return words


def temper_mask(w):
    y = list(w)
    t = [0] * 32
    for bi in range(32 - 11):
        t[bi] = y[bi + 11]
    y = [y[i] ^ t[i] for i in range(32)]

    t = [0] * 32
    for bi in range(7, 32):
        t[bi] = y[bi - 7]
    y = [y[i] ^ (t[i] if (0x9D2C5680 >> i) & 1 else 0) for i in range(32)]

    t = [0] * 32
    for bi in range(15, 32):
        t[bi] = y[bi - 15]
    y = [y[i] ^ (t[i] if (0xEFC60000 >> i) & 1 else 0) for i in range(32)]

    t = [0] * 32
    for bi in range(32 - 18):
        t[bi] = y[bi + 18]
    y = [y[i] ^ t[i] for i in range(32)]
    return y


def state_to_bits(mt):
    v = 0
    for i, w in enumerate(mt):
        v |= (w & MASK) << (i * 32)
    return v


def evaluate(mask_row, state_bits):
    return bin(mask_row & state_bits).count("1") & 1


def _selftest():
    import random
    from mt19937 import MT19937, temper

    seed = 0x1234ABCD
    ref = MT19937(seed)
    real = list(ref.mt)
    masks = ident_words()
    ref.idx = N

    got = []
    for t in range(50):
        if ref.idx >= N:
            ref.twist()
            twist_mask(masks)
            real = list(ref.mt)
        y = real[ref.idx]
        out = temper(y)
        eq = temper_mask(masks[ref.idx])
        bits = state_to_bits(MT19937(seed).mt)
        for b in range(32):
            if evaluate(eq[b], bits) != ((out >> b) & 1):
                print("MISMATCH at t=%d bit=%d" % (t, b))
                return False
        got.append(out)
        ref.idx += 1
    print("selftest ok: 50 outputs, 1600 bit equations match the reference")
    return True


if __name__ == "__main__":
    raise SystemExit(0 if _selftest() else 1)