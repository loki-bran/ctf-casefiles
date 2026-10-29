# Cryptopals Set 3, Challenge 22 — recover an MT19937 seed from a timestamp

**Status:** SOLVED, reproducible.
**Solver:** `solvers/s3c22.py`
**Date:** 2026-10-28

The seed is a unix timestamp. That does not make it unknown, only un-narrowed.
One output plus a guess about when the generator was seeded is enough, because
the search space is small enough to walk.

## What you are given, and what you have to find

**Given:** one 32-bit output from an MT19937, and the fact that it was seeded
with a unix timestamp. You do not get the timestamp. You may get roughly when.
**Find:** the seed.
**A correct answer looks like this:** you regenerate the stream from your
candidate seed and get the same output word back, and the next word you predict
also matches. One match is thin comfort at 32 bits; the second word is what
turns a guess into an answer.

The timestamp does not make the seed unknown, only un-narrowed. A window of an
hour is 3,601 candidates, and 3,601 candidates is a for-loop.

## In plain words

MT19937 is a random number machine. You give it a number when you start it (the
seed) and it produces a long strip of numbers that look random. Give the same
seed twice and you get the same strip, every time.

Here someone started that machine using the clock as the seed. Then they handed
you one number off the strip and told you roughly when they started it. Clock
times are guessable, so you don't have to guess the seed blindly: start your own
copy at every clock time within an hour of the guess, and see which start
reproduces the number you were given.

One number lining up is weak. An hour is 7201 starts, and one of them matching
by pure chance is about a one in 600,000 event, so it does happen. The proof is
the next part: take the start that matched, ask it for the next eleven numbers,
and compare them against the strip you kept. All eleven landing means you found
the seed, not a lucky collision.

```
real machine    seed = 1729999999  (a clock time)
                strip: n0 n1 n2 n3 ... n11     <- you are handed n0 only

your machine    for t in 1729996399 .. 1730003599:   (one hour either side)
                    if first_number(t) == n0:
                        candidate = t

candidate   ->  strip: n0 n1 n2 n3 ... n11    <- must match the strip you kept
                                 ^^ the other eleven are the proof
```

## Reproduce this

```
python3 solvers/s3c22.py
```
Expected output, all lines, from a run on 2026-10-28 from the repo root (two
consecutive runs produced identical bytes, diffed):
```
seed recovered                 match=True
predicts next 11               match=True
predicts after 100 skips       match=True
outside window finds none      match=True
window 7201 seeds
4 passed, 0 failed
```
Needs nothing but Python 3. No dependencies. About three seconds, all of it the
seed walk.

## The steps

1. **Harvest one output.** Seed the real generator with the timestamp
   `1729999999`, take 12 outputs, hand forward only the first. That is the whole
   known plaintext: one 32-bit number.

2. **Seed every candidate in a window and compare the first output.**
   `MT19937(seed).next_u32()` for each seed in `guess ± 3600`. A candidate is a
   hit when its first output equals the harvested one.

3. **The wrong move, named as a step: stop when a seed matches.** One output is
   32 bits, so inside a window of 7201 seeds you expect success by luck about
   7201 times in 4.3 billion. It happens; it is not evidence. The step that
   turns a match into an answer is the next one.

4. **Predict what comes after.** Generate 12 outputs from the recovered seed and
   compare words 1 through 11 against the real stream. Then skip 1000 and
   compare the word after. If both match, the seed is the seed.

5. **Negative control.** Generate an output from a seed a million away from the
   guess and run the same walk. It must return nothing. Without this, "recovered
   in 3 seconds" is indistinguishable from "recovered anything in 3 seconds".

## Why the window is the whole trick

MT19937's seeding is cheap: 624 multiply-adds to reach the state, then one
temper. Walking 7201 seeds is 3 seconds of Python, so a window of one hour
around a guessed timestamp is free. Widen it to a year and the same code takes
hours, which is why the attack is described as a timestamp attack and not a
general one.

The first output is a filter, not a proof. That distinction is the same one as
the padding-oracle case: one yes/no answer from the target is enough to decrypt
a block, but only because it is asked a few thousand times and the answers are
checked against each other.

## What this unlocks

- **C23** — clone the generator from 624 outputs with no seed at all. Already
  carried inside `solvers/mt19937.py` and published in the C21 case file as the
  state-recovery line; it is not a separate case here.
- **C24** — MT19937 as a stream cipher with a recovered key. Needs this plus
  C23, and neither is the hard part.

## Exercise (optional, one real one)

The window is one hour. Take the same harvested output and set `window = 86400`
(a day either side, 172801 seeds). Run it and note the wall time. Then answer
one question: at what window size does the brute force stop being free on your
machine? That number is why timestamp seeds are a bad idea, and it is your
machine's number, not mine.

## Miss list, kept honest

- I printed a stopwatch line with the seconds in it first. That breaks the rule
  the whole repo runs on: two runs have to compare byte for byte, and a stopwatch
  never does. The line is now the search size, `window 7201 seeds`.
- My first draft also folded the C23 state-recovery check into this case. It is
  already published under C21, so adding it again would have made a duplicate
  case look like a new break.