# Cryptopals Set 3, Challenge 21 — Implement MT19937 (Mersenne Twister)

**Status:** SOLVED, reproducible. This one is a build, not a break.
**Solver:** `solvers/mt19937.py`
**Date:** 2026-10-26


## Reproduce this

Known misses: none in the claim below. One reference vector I half-remembered did
not check out and is listed under **Miss list** rather than tuned away.
```
python3 solvers/mt19937.py
```
Expected output, all five lines, from a run on 2026-10-26 from the repo root
(two consecutive runs produced identical bytes):
```
first5 [3499211612, 581869302, 3890346734, 3586334585, 545404204] match True
10000th 4123659995 match True
untemper(temper(x)) == x for 2000 words: True
state recovery predicts next 10: True
offset-by-one clone ok: True
```
Needs nothing but Python 3. No dependencies.

## What MT19937 is

A 32-bit linear generator with a 624-word state. Two halves, and keeping them
apart is the whole trick:

1. **Twist** — the state update. Every 624 outputs the whole state is stirred
   once, each word borrowing the top bit of the next word and a word 397 ahead.
2. **Temper** — the output scramble applied to the current state word on the way
   out. Three XOR-shifts and one more. It is a bijection, which is why it can be
   undone exactly.

Constants, from the reference:
```
N = 624, M = 397
MATRIX_A = 0x9908B0DF
seed:  mt[0] = seed
       mt[i] = 1812433253 * (mt[i-1] ^ (mt[i-1] >> 30)) + i        (mod 2^32)
twist: y  = (mt[i] & 0x80000000) | (mt[(i+1) % N] & 0x7FFFFFFF)
       mt[i] = mt[(i+M) % N] ^ (y >> 1) ^ (MATRIX_A if y & 1 else 0)
temper: y ^= y >> 11
        y ^= (y <<  7) & 0x9D2C5680
        y ^= (y << 15) & 0xEFC60000
        y ^= y >> 18
```

## How it is verified (two separate proofs, not one)

**Proof 1 — outside numbers.** Seed 5489 is the seed the reference distribution
ships with, so its output is a number I did not produce. First five words and the
10000th word match exactly. If my twist or temper were wrong anywhere, the
10000th would not land: that is 10000 outputs and 16 twists deep.

**Proof 2 — invert and predict.** The tempered output is reversible. Take 624
consecutive outputs, untemper each one, and you hold the internal state. Rebuild
a generator on that state and it predicts the next outputs exactly, not
approximately. Also checked after sliding the stream by one word, so the recovery
does not secretly depend on starting at a twist boundary.

Proof 1 says my generator agrees with someone else's. Proof 2 says the state is
recoverable from public output alone, which is the actual weakness C22 and C23
attack. Both pass. Neither one is a restatement of the other.

## The untemper

Three of the four temper steps are `x ^= (x << s) & mask` or `x ^= x >> s`. Both
are invertible by feeding the partially recovered word back through the same
shift a few times: each pass regrows the bits the shift did not yet know about.
Five passes is more than enough for 32 bits. Nothing clever, just iteration to a
fixed point:

```
undo_right(y, s):  x = y; repeat 5: x = y ^ (x >> s)
undo_left(y, s, m): x = y; repeat 5: x = y ^ ((x << s) & m)
```

## Miss list (what did not hold)

- A third reference vector, 1000th output = 998154573, was in my head and not in
  front of me. My run prints 1341017984 at index 999. I could not source
  `998154573` to the canonical file, so I dropped the check instead of editing the
  number until it matched. Two vectors I can point to beat three vectors where one
  came from memory.
- First run of the script hung and ate a timeout: I wrote
  `while rng.idx < 1000: rng.next_u32()` and the index wraps at 624, so that
  condition is always true. Cost one dead run. Fix is to count calls, not read the
  internal cursor.

## What this unlocks

- **C22** — recover an MT19937 seed from a timestamp: brute-force a small window
  of seeds and match the first output. Needs only this generator.
- **C23** — clone the generator from 624 outputs with no seed at all. That is
  `untemper` plus the state-rebuild proof above; the machinery is already here and
  already passing.

Reading this file is not the same as running it. If you run it and a line does not
match, the file is wrong and I want the line.
