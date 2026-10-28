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

    def init_by_array(self, key):
        """init_by_array from mt19937ar.c, verbatim arithmetic."""
        self.mt[0] = 19650218 & MASK
        for i in range(1, N):
            prev = self.mt[i - 1]
            self.mt[i] = (1812433253 * (prev ^ (prev >> 30)) + i) & MASK
        i, j = 1, 0
        for _ in range(max(N, len(key))):
            prev = self.mt[i - 1]
            self.mt[i] = (self.mt[i] ^ ((prev ^ (prev >> 30)) * 1664525)) & MASK
            self.mt[i] = (self.mt[i] + key[j] + j) & MASK
            i += 1
            j += 1
            if i >= N:
                self.mt[0] = self.mt[N - 1]
                i = 1
            if j >= len(key):
                j = 0
        for _ in range(N - 1):
            prev = self.mt[i - 1]
            self.mt[i] = (self.mt[i] ^ ((prev ^ (prev >> 30)) * 1566083941)) & MASK
            self.mt[i] = (self.mt[i] - i) & MASK
            i += 1
            if i >= N:
                self.mt[0] = self.mt[N - 1]
                i = 1
        self.mt[0] = 0x80000000
        self.idx = N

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


def from_array(key):
    rng = MT19937(5489)
    rng.init_by_array(key)
    return rng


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
    # 1. Two reference seedings, labelled by entry point, because the two
    #    produce different streams and mixing them up is how a case file lies.
    #    init_genrand(5489): the values mt19937ar.c's main test prints.
    rng = MT19937(5489)
    stream = [rng.next_u32() for _ in range(10000)]
    first5 = stream[:5]
    want5 = [3499211612, 581869302, 3890346734, 3586334585, 545404204]
    v10000 = stream[9999]
    print("first5", first5, "match", first5 == want5)
    print("10000th", v10000, "match", v10000 == 4123659995)

    #    init_by_array([0x123,0x234,0x345,0x456]): the values the distributed
    #    mt19937ar.out opens with. Different seeding, different stream.
    arr_rng = from_array([0x123, 0x234, 0x345, 0x456])
    arr5 = [arr_rng.next_u32() for _ in range(5)]

    want_arr5 = [1067595299, 955945823, 477289528, 4107218783, 4228976476]
    print("array-seeded first5", arr5, "match", arr5 == want_arr5)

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

    # 4. Same recovery, starting anywhere in the stream and not only at a
    #    twist boundary. An earlier version of this check compared five
    #    outputs, which is not evidence for a stream-length claim; this one
    #    walks 200000 outputs at five different offsets. Measured, not proven:
    #    why a shifted window is as good as the canonical state is in the case
    #    file, labelled as unexplained.
    def offset_clone_holds(offset, horizon):
        rng = MT19937(999)
        for _ in range(offset):
            rng.next_u32()
        outs = [rng.next_u32() for _ in range(N)]
        clone = MT19937(0)
        clone.mt = [untemper(o) for o in outs]
        clone.idx = N
        for _ in range(horizon):
            if clone.next_u32() != rng.next_u32():
                return False
        return True

    horizon = 200000
    held = [offset_clone_holds(k, horizon) for k in (1, 2, 3, 4, 7)]
    print("offset-window clone, 200000 outputs at offsets 1,2,3,4,7:"
          " all identical", all(held))


if __name__ == "__main__":
    main()
