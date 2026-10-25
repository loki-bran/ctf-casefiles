#!/usr/bin/env python3
"""MT19937 from the spec, plus temper/untemper.

Cryptopals Set 3 C21 (implement MT19937) and the machinery C22/C23 need.
No imports beyond sys. Python 3.
"""

N = 624
M = 397
MATRIX_A = 0x9908B0DF
UPPER = 0x80000000
LOWER = 0x7FFFFFFF
MASK = 0xFFFFFFFF


class MT19937:
    def __init__(self, seed):
        self.mt = [0] * N
        self.idx = N
        self.mt[0] = seed & MASK
        for i in range(1, N):
            prev = self.mt[i - 1]
            self.mt[i] = (1812433253 * (prev ^ (prev >> 30)) + i) & MASK

    def twist(self):
        for i in range(N):
            y = (self.mt[i] & UPPER) | (self.mt[(i + 1) % N] & LOWER)
            nxt = self.mt[(i + M) % N] ^ (y >> 1)
            if y & 1:
                nxt ^= MATRIX_A
            self.mt[i] = nxt
        self.idx = 0

    def next_u32(self):
        if self.idx >= N:
            self.twist()
        y = self.mt[self.idx]
        self.idx += 1
        return temper(y)


def temper(y):
    y ^= (y >> 11)
    y ^= (y << 7) & 0x9D2C5680
    y ^= (y << 15) & 0xEFC60000
    y ^= (y >> 18)
    return y & MASK


def _undo_right(y, shift):
    """Invert y ^= y >> shift by regrowing the top bits downward."""
    x = y
    for _ in range(5):
        x = y ^ (x >> shift)
    return x & MASK


def _undo_left(y, shift, mask):
    """Invert y ^= (y << shift) & mask by regrowing the low bits upward."""
    x = y
    for _ in range(5):
        x = y ^ ((x << shift) & mask)
    return x & MASK


def untemper(y):
    y = _undo_right(y, 18)
    y = _undo_left(y, 15, 0xEFC60000)
    y = _undo_left(y, 7, 0x9D2C5680)
    y = _undo_right(y, 11)
    return y & MASK


def main():
    # 1. Canonical vectors from the MT19937 distribution (mt19937ar.out,
    #    seed 5489). These come from the reference implementation, not me.
    rng = MT19937(5489)
    stream = [rng.next_u32() for _ in range(10000)]
    first5 = stream[:5]
    want5 = [3499211612, 581869302, 3890346734, 3586334585, 545404204]
    v10000 = stream[9999]
    print("first5", first5, "match", first5 == want5)
    print("10000th", v10000, "match", v10000 == 4123659995)

    # 2. Temper/untemper round trip on random-looking words.
    probe = [(i * 2654435761) & MASK for i in range(1, 2001)]
    rt = all(untemper(temper(v)) == v for v in probe)
    print("untemper(temper(x)) == x for 2000 words:", rt)

    # 3. State recovery: 624 consecutive outputs -> state -> next exact.
    rng = MT19937(12345)
    outs = [rng.next_u32() for _ in range(N)]
    state = [untemper(o) for o in outs]
    clone = MT19937(0)
    clone.mt = state[:]
    clone.idx = N
    predicted = [clone.next_u32() for _ in range(10)]
    actual = [rng.next_u32() for _ in range(10)]
    print("state recovery predicts next 10:", predicted == actual)

    # 4. Same recovery after a twist boundary is crossed.
    rng = MT19937(999)
    rng.next_u32()  # shift the stream by one
    outs = [rng.next_u32() for _ in range(N)]
    clone = MT19937(0)
    clone.mt = [untemper(o) for o in outs]
    clone.idx = N
    print("offset-by-one clone ok:", [clone.next_u32() for _ in range(5)]
          == [rng.next_u32() for _ in range(5)])


if __name__ == "__main__":
    main()
