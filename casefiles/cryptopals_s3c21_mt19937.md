# Cryptopals Set 3, Challenge 21 — Implement MT19937 (Mersenne Twister)

**Status:** SOLVED, reproducible. This one is a build, not a break.
**Solver:** `solvers/mt19937.py`
**Date:** 2026-10-26


## What you are given, and what you have to find

**Given:** the MT19937 spec and nothing else. No library, no reference code.
**Find:** an implementation that emits exactly the reference stream. Not
approximately, not statistically. Same 32-bit words, same order.
**A correct answer looks like this:** the first five outputs match the published
vector (`3499211612, 581869302, ...`), the 10,000th matches, an array-seeded
generator matches too, and un-tempering any output word gives back the state
word it came from. That last one is the point: a correct implementation is also
an invertible one, and step 23 needs the inverse.

**This file is a build, not a break.** Nothing is being attacked here. The attack
files after it borrow this generator, so the only thing that matters is that it
is bit-exact.

## Reproduce this

Known misses: none in the claim below. One reference vector I half-remembered did
not check out and is listed under **Miss list** rather than tuned away.
```
python3 solvers/mt19937.py
```
Expected output, all six lines, from a run on 2026-10-26 from the repo root
(two consecutive runs produced identical bytes, diffed):
```
first5 [3499211612, 581869302, 3890346734, 3586334585, 545404204] match True
10000th 4123659995 match True
array-seeded first5 [1067595299, 955945823, 477289528, 4107218783, 4228976476] match True
untemper(temper(x)) == x for 2000 words: True
state recovery predicts next 10: True
offset-window clone, 200000 outputs at offsets 1,2,3,4,7: all identical True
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

**Proof 1 — outside numbers, two seedings.** The numbers below come from
Matsumoto's reference C source (`mt19937ar.c`), which I download and compile
locally, not from my own generator. Two different entry points, which are not the
same stream and must not be conflated:

- `init_genrand(5489)`: first five words as above, 10000th = 4123659995. That
  10000th value is also the one the C++ standard requires of a
  default-constructed `std::mt19937`, so there are two independent parties
  agreeing with my code on that line.
- `init_by_array([0x123,0x234,0x345,0x456])`: first five words start 1067595299.
  **This is what the shipped `mt19937ar.out` file actually contains.** It has no
  seed-5489 block in it at all.

If my twist or temper were wrong anywhere, the 10000th would not land: that is
10000 outputs and 16 twists deep.

**Proof 2 — invert and predict.** The tempered output is reversible. Take 624
consecutive outputs, untemper each one, and you hold the internal state. Rebuild
a generator on that state and it predicts the next outputs exactly, not
approximately. Also checked after sliding the stream by up to seven words, so the
recovery does not secretly depend on starting at a twist boundary. That half
used to be five outputs, which is not evidence; it is 200000 outputs at five
offsets now. See the next section for what that does and does not prove.

Proof 1 says my generator agrees with someone else's. Proof 2 says the state is
recoverable from public output alone, which is the actual weakness C22 and C23
attack. Both pass. Neither one is a restatement of the other.

## Offsets: what a shifted window actually buys you

The textbook version of this attack says *start at a twist boundary*: take
exactly 624 outputs from the top of a block, untemper them in order, and you hold
the state. Two honest facts sit on either side of that sentence, and this file
carried only the weak one until 2026-10-28.

**The measurement.** A "window" taken at an arbitrary offset also reproduces the
stream exactly. Same generator, seed 999, skip k outputs, take the next 624,
untemper, rebuild, compare word for word:

```
offset-window clone, 200000 outputs at offsets 1,2,3,4,7: all identical True
```

200000 words is 320 full twists. This is the strongest form of the claim I can
state, because it compares actual generated words and not internal arrays. The
line it replaces compared five words at one offset, which was a rounding error
dressed as a proof, and I had shipped it that way since 2026-10-26.

**What a shifted window is.** One structural fact I did check, cheaply: for the
offset-1 window, untempering gives you the true state's slots 1 through 623 in
order, followed by the untempered word the *next* block produces in slot 0.
Verified against the live state, not reconstructed from memory:
`recovered[0:623] == T[1:624]` came back True, where `T` is the state that
produced the window's first 623 outputs.

**What I could not do, twice.** State exactly why that keeps the two streams
identical for 200000 words instead of for a handful. I wrote two comparisons of
clone state against live state and got the block alignment wrong both times,
producing 623 mismatches and then a slot-623 mismatch, both of which contradict
the clean stream result. The stream result is measured word-on-word and does not
care about my alignment. My explanation does. So the measurement is published and
the mechanism is not.

That is the split this repo runs on: a claimed reason needs a check behind it or
it is testimony. This paragraph is testimony. The line above it is the check.

If you read this and can state the invariant correctly, that is worth more to
this file than another passing run. I have been wrong about it twice in an
afternoon and I would rather be told than keep guessing.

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
- **A source was mislabelled, caught by a cold reader.** Dylan ran the spec
  independently, matched all five lines, and then found the hole I had shipped:
  I wrote that 3499211612 was "the seed the reference distribution ships with."
  It is not. The distributed `mt19937ar.out` opens with
  `1000 outputs of genrand_int32()` at 1067595299, which is `init_by_array`, and
  it ends with a `genrand_real2` block. 3499211612 is `init_genrand(5489)`. His
  words: "your numbers are the right numbers under the wrong source," and "same
  defect as the gate: the claim was decided before it was checked." Fix: the
  attribution above is corrected and the `init_by_array` vector is now a checked
  line of its own, so a reader who goes to the file gets the number the file
  actually has.
- My own off-by-one on that same vector, twice: counting "10000 calls after five
  printed" and reading the 10001st word. The reference C prints 4123659995 at
  call 10000 exactly; my first driver printed the next one and I briefly thought
  the vector was wrong. Count calls, don't eyeball offsets.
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
