#!/usr/bin/env python3
"""S3C25: MT19937 state recovery from truncated outputs.

C21-C24 clone the Mersenne generator from 624 full 32-bit words: untemper each
one and the state is handed to you. This one drops the low bit of every output,
so each observation is 31 bits, not 32. The naive clone has nothing to grab.

It still falls, because twist and temper are XOR, shift and AND with a constant.
That makes every output bit a linear combination of the 19968 bits of the
starting state. 31 known bits per output buys 31 equations; enough outputs buy
enough equations, and Gaussian elimination over GF(2) finishes it.

The part worth remembering: matching every value you were handed is not
evidence. At 1200 outputs the fitted state reproduces all 1200 observations and
still predicts 1 of the next 5. Full rank needs 1250.

    python3 s3c25.py
"""

import random
import time

import lin_mt as L

SEED = 0xC0FFEE01
OBSERVED = 1700   # enough truth to check a long run after each fit
SHORT = 1200      # rank-deficient fit: reproduces the data, gets the future wrong
FIT = 1300        # full rank
CHECK = 400       # how far past the fit each run is checked
PREDICT = 5


def target(n, seed=SEED):
    r = random.Random(seed)
    return [r.getrandbits(32) >> 1 for _ in range(n)]


def equations(outs):
    """Rows (mask, rhs) tying 31 bits of each output to the starting state."""
    masks = L.ident_words()
    rows = []
    for t, o in enumerate(outs):
        if t % L.N == 0:
            L.twist_mask(masks)
        eq = L.temper_mask(masks[t % L.N])
        # observed bit b is output bit b+1, because the low bit was dropped
        for b in range(31):
            rows.append((eq[b + 1], (o >> b) & 1))
    return rows


def eliminate(rows):
    piv = {}
    for row, rhs in rows:
        while row:
            lead = row.bit_length() - 1
            hit = piv.get(lead)
            if hit is None:
                piv[lead] = (row, rhs)
                break
            row ^= hit[0]
            rhs ^= hit[1]
        else:
            if rhs:
                raise SystemExit("inconsistent system: a row said 0 = 1")
    return piv


def back_substitute(piv):
    """Free bits fixed at 0, pivots solved. Returns the state bit vector."""
    val = 0
    for lead in sorted(piv):
        row, rhs = piv[lead]
        if rhs ^ (bin(row & val).count("1") & 1):
            val |= (1 << lead)
    return val


def parked(val):
    """A generator sitting on the recovered state, ready to twist."""
    from mt19937 import MT19937
    state = [(val >> (i * 32)) & 0xFFFFFFFF for i in range(L.N)]
    g = MT19937(0)
    g.mt = state
    g.idx = L.N
    return g


def run(fit, outs):
    t0 = time.time()
    rows = equations(outs[:fit])
    piv = eliminate(rows)
    val = back_substitute(piv)
    g = parked(val)
    for _ in range(fit):
        g.next_u32()
    after = [g.next_u32() >> 1 for _ in range(CHECK)]
    truth = outs[fit:fit + CHECK]
    wrong = [i for i, (a, b) in enumerate(zip(after, truth)) if a != b]
    return {
        "fit": fit,
        "rank": len(piv),
        "match": len(after) - len(wrong),
        "wrong": wrong,
        "seconds": time.time() - t0,
    }


def main():
    outs = target(OBSERVED)

    for fit in (SHORT, FIT):
        r = run(fit, outs)
        tail = ""
        if r["wrong"]:
            tail = " (%d wrong, last one %d positions in)" % (
                len(r["wrong"]), r["wrong"][-1])
        print("fit %d: rank %d  next %d after the fit: %d/%d match%s"
              % (r["fit"], r["rank"], CHECK, r["match"], CHECK, tail))

    # the answer: state from FIT outputs, five draws on from there
    piv = eliminate(equations(outs[:FIT]))
    g = parked(back_substitute(piv))
    for _ in range(FIT):
        g.next_u32()
    pred = [g.next_u32() >> 1 for _ in range(PREDICT)]
    truth = outs[FIT:FIT + PREDICT]
    print("next5: %s  (right %d/%d)"
          % (pred, sum(1 for a, b in zip(pred, truth) if a == b), PREDICT))


if __name__ == "__main__":
    main()