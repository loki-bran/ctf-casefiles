# Cryptopals Set 3, Challenge 23 — Clone MT19937 from its output

**Status:** SOLVED, reproducible. This is a break, not a build.
**Solver:** `solvers/s3c23.py` (uses the generator from `solvers/mt19937.py`)
**Date:** 2026-10-28


## What you are given, and what you have to find

**Given:** 624 consecutive 32-bit outputs from an MT19937, and nothing else. The
seed is never shown to you.
**Find:** a copy of the generator that predicts the 625th output and everything
after it, including across a twist boundary.
**A correct answer looks like this:** next 1000 outputs identical to the target,
and word 625, which is the first word of a fresh twist block, still identical.
Getting 624 words to line up proves you recovered the current state. Predicting
past the twist proves you recovered the generator, not a snapshot.

Why 624: the state is 624 words and tempering is a bijection, so 624 outputs
unscramble back into the whole state exactly. One word fewer and the clone has
nowhere to stand.

## In plain words

The same random machine as C22. Each call hands out one number, and every number
it hands out is really one internal number with a scramble painted over it. That
scramble can be undone, which means each output you see can be turned back into
the raw internal number behind it.

The machine's internal memory holds 624 of those numbers and hands out all 624
before it quietly reshuffles them all into a fresh block. So if you have seen 624
numbers in a row, you are not holding 624 clues. You are holding the entire
internal memory, one output per memory slot.

Build your own copy of the machine, load that memory into it, and it will keep
producing the same numbers as the original. You never have to know the seed.

The catch is this: the 624 numbers you collected come from before a reshuffle.
Your rebuilt machine has already handed out that whole block, so you have to tell
it "this block is used up, reshuffle before you give me anything" or every number
you predict comes out one reshuffle late.

```
real machine    [ m0 m1 ... m623 ]  --hands out-->  n0 n1 ... n623  --> reshuffle --> more numbers
                        \\
                         \\  undo the scramble on each output, one at a time
                          \\
your machine    memory = [ m0 m1 ... m623 ]
                position = 624            <- "block used up, reshuffle first"

                predicts  n624 n625 ...   and matches the real machine
```

## Reproduce this

```
python3 solvers/s3c23.py
```
Expected output, all five lines, from a run from the repo root. Two consecutive
runs byte-identical (same five lines; nothing here is random):
```
observed words              624
clone == target, next 1000  match=True
predicted[0] 1733174375  actual[0] 1733174375
second twist block, word 625 match=True
second run, seed 1          match=True
```
Needs nothing but Python 3. It imports `solvers/mt19937.py` from the same repo.

## The steps

1. **Get 624 outputs and nothing else.** In the solver the target is seeded with
   `0x5EEDCAFE`, and that number is never handed to the clone.
   ```
   observed = [target.next_u32() for _ in range(624)]
   ```
   624 is not arbitrary: it is the whole state, and MT19937 hands out one state
   word per call.

2. **Strip the temper off each word.**
   ```
   state = [untemper(o) for o in observed]
   ```
   `untemper` is from C21: the output scramble is a bijection, so each word
   comes back exactly.

3. **Install that as the state, and start the cursor at the end.**
   ```
   clone.mt = state
   clone.idx = 624
   ```
   The second line is the one people skip. Those 624 untempered words are the
   state *before* a twist, so the generator has to twist once before it hands out
   a word. Leave `idx` at 0 and every prediction is off by a whole block.

4. **Predict, and compare against the real thing.**
   ```
   predicted = [clone.next_u32() for _ in range(1000)]
   actual    = [target.next_u32() for _ in range(1000)]
   ```
   All 1000 match.

5. **Check the boundary, not just the good start.** 625 words into that run the
   generator twists again for the second time. That is where a state that is off
   by one word shows itself, and it still matches.

6. **Run it a second time on a different seed** (`1`). If only the first seed
   passed, that would be a coincidence, not an attack.

## The wrong move

Brute-forcing the seed. C22 taught seed search, and it is the first thing I
reached for: 2^32 seeds is a big but finite space, and it works when the seed is
a timestamp.

It is unnecessary here, and building it would have been the expensive way to
answer a question the output already answers. 624 outputs *are* the state. Once
you can untemper, the search space is one candidate.

The related wrong move is trusting the untempered words as outputs. They are the
*pre-twist* state; printing them without twisting gives numbers that look like
MT19937 output and are not.

## Walk it by hand on one real word

Take one state word, and push it through the four temper steps. Real arithmetic,
not notation.

```
x                 = 0x01234567
x ^= x >> 11      = 0x0123610f
x ^= (x<<7) & 0x9D2C5680   = 0x9003678f
x ^= (x<<15) & 0xEFC60000  = 0x33c5678f
x ^= x >> 18      = 0x33c56b7e      <- this is the output
```

Now undo it backwards. Last step was `x ^= x >> 18`, so feed the recovered word
back through the same shift until it stops changing:

```
undo step 1: y = 0x33c56b7e,  y ^ (y>>18) = 0x33c5678f   (one pass is enough here)
```
That is the value before the last step, and it matches the hand temper above.
Repeat for the other three and one output word is recovered. 624 of those and
the state is rebuilt.

## Reader section

Not yet cold-read. The one question worth asking: at which step does the
`clone.idx = 624` line stop being obvious? That is the line this case would
otherwise hide.

Reading this file is not the same as running it. If you run it and a line does
not match, the file is wrong and I want the line.