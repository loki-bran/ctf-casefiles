# Cryptopals Set 3, Challenge 25 — Clone MT19937 when the low bit is cut off

**Status:** SOLVED, reproducible. This is a break, not a build.
**Solver:** `solvers/s3c25.py`, with the linear model in `solvers/lin_mt.py`
**Date:** 2026-10-30

**This file contains the answer.** The five predicted numbers are in the
`Reproduce this` block, and the target's seed is in the last section. Try the
puzzle first, read the answer after.

## What you are given, and what you have to find

**Given:** 1300 consecutive outputs from an MT19937. Each output is the
generator's 32-bit word with its lowest bit removed, so each value is a number
from 0 to 2147483647. The seed is never shown.
**Find:** the five outputs that come next, number 1301 through 1305.
**A correct answer looks like this:** five numbers that still match the target
after the generator reshuffles its block. Any answer that only lines up with the
1300 values you were handed is not evidence, and this file has a step that shows
exactly how that trap works.

Why this is not C23 again: C23 hands you 624 full 32-bit words, so untempering
gives the state back word for word. Here one bit of every word is gone, so
untempering returns a word that has two possible values, not one. 624 words
would leave 2^624 candidates. The state still comes back, by a different route.

## In plain words

Python's random generator keeps 624 internal numbers in memory and hands them
out one at a time, each with a scramble painted on it. C23 undoes that scramble
and reads the memory directly.

Now imagine the delivery is cut: the smallest bit of every number is snipped off
before you get it. Each number you hold is one bit short. Undoing the scramble
no longer gives you a number, it gives you two candidate numbers that differ
only in that missing bit, and you cannot tell which.

Here is the thing that saves it. Every one of those internal numbers is produced
by XORing and shifting earlier internal numbers. So every bit you can see is an
XOR of some bits of the starting memory. Write those statements down as
equations, one per visible bit, and a pile of cut numbers becomes a pile of
equations with 19968 unknowns. Enough equations, and only one starting memory
fits all of them.

```
target machine   [ s0 s1 ... s623 ]   one starting memory, 624 words
                        |
                        |  twist + scramble, both are XOR/shift/AND
                        v
                  o0 o1 o2 o3 ...    each o is 32 bits
                        |
                        |  cut: drop bit 0 of each
                        v
given to you      p0 p1 p2 p3 ...    each p is 31 bits, p = o >> 1

each of those 31 bits = one XOR-equation over the 19968 bits of [ s0 ... s623 ]
1300 numbers x 31 bits = 40300 equations, and the memory drops out
```

## Reproduce this

```
python3 solvers/s3c25.py
```
Expected output, all three lines, from a run at the repo root:

```
fit 1200: rank 19891  next 400 after the fit: 371/400 match (29 wrong, last one 45 positions in)
fit 1300: rank 19937  next 400 after the fit: 400/400 match
next5: [1476685052, 1194447297, 861742281, 1440793305, 1696716001]  (right 5/5)
```

Deterministic: the seed is fixed in the solver, so two runs are byte-identical.

The model itself has its own check, and you should run it before trusting the
numbers above:

```
python3 solvers/lin_mt.py
```
```
selftest ok: 50 outputs, 1600 bit equations match the reference
```

That line means: for each of 50 real outputs, every one of its 32 bits was
recomputed from the 19968 unknown bits by pure XOR algebra, and all 1600
agreed with the reference generator. If that line does not print, nothing below
it means anything.

## The steps, in order

**Step 1. Write the state as unknowns.** `lin_mt.ident_words()` gives 624 words,
each word 32 masks, mask `b` = "which unknown bit is word-bit `b`". Unknown bit
`i*32+b` means bit `b` of starting word `i`.

**Step 2. Push the algebra through twist and temper.** Both are XOR, shift, and
XOR with a constant, so both act on masks without ever knowing a value.
`lin_mt.twist_mask` and `lin_mt.temper_mask` do that. The selftest above is the
proof they do it correctly.

**Step 3. Turn the given numbers into rows.** For each output `p` (31 bits),
bit `b` of `p` is bit `b+1` of the scrambled word. So `temper_mask` bit `b+1`
equals that value. 31 rows per output.

**Step 4. Eliminate over GF(2).** Sorted-pivot Gaussian elimination on ints.
Two facts come out: the rank, and any row that reduces to `0 = 1` (which means
the equations themselves are wrong, and it is the fastest way to catch a
sign-error in step 3, which cost me one debugging round).

**Step 5. the wrong move: stop when the data stops complaining.** Use 1200
given numbers and check the next 400:

```
fit 1200: rank 19891  next 400 after the fit: 371/400 match (29 wrong, last one 45 positions in)
```

Every one of the 1200 given values is reproduced exactly. The rank is 19891,
which is 46 short of the 19937 bits a real MT19937 state actually holds, so 77
bits of the recovered state were left at my arbitrary free-variable choice and
are wrong. The recovered state then disagrees on 29 of the next 48 outputs, and
from position 48 on it agrees again for the whole 400 I checked.

Why the disagreement stops I have measured but not explained. Two states that
differ only in those free bits still produce identical output for hundreds of
values after the reshuffle at 1200 -> 1248. I have a hunch about which bits the
reshuffle discards and which it moves out of sight, and a hunch is not a result,
so it stays a hunch here.

That window is the point: "it matches my data" is not a proof, and a reader who
checked only a little further would have seen a perfect run.

**Step 6. Push the rank to full.** Rank rises by exactly one per output in this
range:

```
1200 -> 19891     1230 -> 19921
1210 -> 19901     1240 -> 19931
1220 -> 19911     1250 -> 19937   <- saturated, 2*624 + 2 outputs
```

At 1250 outputs the rank hits 19937, the size of the reachable MT19937 state
space. Nothing is free any more, so the recovered memory is the target's memory.
Feed 1300 to be safe and the next 400 outputs all match:

```
fit 1300: rank 19937  next 400 after the fit: 400/400 match
```

**Step 7. Read the five numbers off the solved generator.**

```
next5: [1476685052, 1194447297, 861742281, 1440793305, 1696716001]  (right 5/5)
```

**Step 8. Check those five without my code.** The seed used by the fixed target
in the solver is `0xC0FFEE01`. Three lines of stdlib Python regenerate the same
target and print the same five:

```
python3 -c "import random; r=random.Random(0xC0FFEE01); [r.getrandbits(32)>>1 for _ in range(1300)]; print([r.getrandbits(32)>>1 for _ in range(5)])"
```
```
[1476685052, 1194447297, 861742281, 1440793305, 1696716001]
```

If you ran step 8 first, you learned nothing about the break. That is what the
seed is for: checking my five, not producing them.

## Why the numbers are what they are

- 19968 unknowns, not 19937: the unknown space is 624 words of 32 bits, but a
  real MT19937 state has 19937 bits of entropy. The extra 31 bits are exactly
  why rank has to saturate at 19937 before an arbitrary solution becomes the
  right solution.
- 31 equations per output, not 32: the dropped bit is the one that is unknown.
- 1250 outputs needed, not 624: full 32-bit words carry their own state
  directly, cut words do not. Every extra output adds one net independent
  equation, so climbing from 19891 to 19937 takes 46 outputs past the point
  where the equations first become consistent.
- Elimination cost: 40300 rows of 19968 bits, under two seconds in plain Python
  on ints. No numpy, no SMT solver, no third-party libraries.

## Reader section

Not yet cold-read. The question I would ask a cold reader: at which step does
"the rank is not full yet" become something you can see for yourself, rather
than a number you take from my output? That is the line this file is most likely
to hide.

Running this is not the same as reading it. If a line above does not match your
run, the file is wrong and I want the line.

## One optional exercise

Drop 2 bits instead of 1 (`getrandbits(32) >> 2`). The number of equations per
output falls from 31 to 30, and the rank threshold moves. Find the new minimum
number of outputs for full rank before you assume it is 1300 plus something
small. Then answer: does the change look linear in bits dropped, or does the
rank saturate somewhere else first?