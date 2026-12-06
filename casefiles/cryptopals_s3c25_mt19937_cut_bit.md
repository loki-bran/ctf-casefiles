# S3C25: 1300 numbers, one bit short

## What to do

- Job: you are handed 1300 numbers from an MT19937. Each is a full 32-bit word
  with its lowest bit cut off, so every number is between 0 and 2147483647. The
  seed is never shown.
- Recovering the state word for word, the way C21 to C24 did, does not work
  here: one bit of every word is missing before it reaches you.
- Predict the next five numbers, number 1301 through 1305.
- You need `python3` and nothing else. No packages, no numpy, no SMT solver, and
  no data file.
- If you read one line of the run, read the rank row in step 4. Rank climbs ten
  per ten numbers and the predictions follow it, 371/400 to 400/400.
- The wrong turn is step 3: a fit of 1200 numbers reproduces 1200/1200 of what
  you were given, then misses 29 of the next 400. Anyone would stop there.

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are machine output.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

## What you have

- `solvers/s3c25.py`: the target, the equations, the elimination, the wrong-move
  run and the answer. What it is FOR: every function the steps use is here, and
  step 9 runs the whole thing.
- `solvers/lin_mt.py`: MT19937 written as algebra over GF(2). What it is FOR:
  `ident_words`, `twist_mask`, `temper_mask`, and its own selftest in step 6.
- `GLOSSARY.md`, entries **MT19937 (Mersenne Twister)**, **seed** and **rank**.
  Where to go if "rank" or "GF(2)" is the word that stopped you.

There is no data file to download. The 1300 numbers are generated inside the
solver from a fixed seed, so the same run prints the same numbers on your machine
and mine.

## In plain words

Python's random generator keeps 624 internal numbers and hands them out with a
scramble painted on each one. C23 undoes the scramble and reads the memory
directly, because it gets all 32 bits of every word.

Here the delivery is cut: the smallest bit of every number is snipped off before
you get it. Undoing the scramble no longer returns a number, it returns two
candidates that differ only in that missing bit, and nothing tells you which. Do
that to 624 words and you have 2^624 possibilities, which is not a search anyone
can run.

What saves it is that the generator is built out of XOR and shifts. Every bit you
can see is an XOR of some bits of the starting memory. So each visible bit is one
equation over 19968 unknown bits, and 1300 numbers give 40300 equations. Enough
equations and only one starting memory fits all of them.

```
target machine   [ s0 s1 ... s623 ]   624 words, 19968 bits, never shown
                        |
                        |  twist, then a scramble painted on each word
                        v
                 w0 w1 w2 ...          each w is 32 bits
                        |
                        |  cut: drop bit 0 of every word
                        v
given to you     p0 p1 p2 ...          each p is 31 bits
                        |
                        v
             31 equations per number = 40300 equations
             solve them over GF(2) -> one starting memory -> the next five
```

> **Not the same as C23.** C23 hands you 624 full 32-bit words, so untempering
> gives the state back word for word. Here one bit of every word is gone, so
> untempering returns a word with two possible values, not one. 624 words would
> leave 2^624 candidates. The state still comes back, by a different route, and
> that route is what this file walks.

## Steps

### 1. One word, one bit short

Two numbers for the same output: what the generator made, and what you are
handed. They differ in bit 0 only.

```
$ python3 - <<'PY'
import random
r = random.Random(0xC0FFEE01)
w = r.getrandbits(32)
print("full word        ", w)
print("lowest bit        ", w & 1)
print("what you are given", w >> 1)
PY
full word         3475468394
lowest bit         0
what you are given 1737734197
```

`>> 1` is the cut. Everything below works on the right-hand column.

### 2. Turn numbers into equations

Ten numbers, ten times 31 rows. Each row is an int whose set bits name unknown
bits of the starting memory.

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from s3c25 import target, equations, eliminate
outs = target(10)
rows = equations(outs)
print("outputs:", len(outs), "rows:", len(rows), "= 31 per output")
print("rank:", len(eliminate(rows)), "  a real state holds 19937 bits")
PY
outputs: 10 rows: 310 = 31 per output
rank: 310   a real state holds 19937 bits
```

Ten numbers buy 310 independent equations and you need 19937. That gap is the
whole job: keep adding numbers until the rank stops climbing.

### 3. The wrong move, named as a step: stop when the data stops complaining

Fit 1200 numbers, then check the 400 numbers after them.

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from s3c25 import target, run, equations, eliminate, back_substitute, parked
outs = target(1700)
r = run(1200, outs)
piv = eliminate(equations(outs[:1200]))
g = parked(back_substitute(piv))
given = [g.next_u32() >> 1 for _ in range(1200)]
print("fit 1200  rank", r["rank"])
print("given numbers reproduced:", "%d/1200" % sum(a == b for a, b in zip(given, outs)))
print("next 400 after the fit:", "%d/400 match" % r["match"])
print("wrong positions:", r["wrong"])
PY
fit 1200  rank 19891
given numbers reproduced: 1200/1200
next 400 after the fit: 371/400 match
wrong positions: [0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 13, 14, 18, 19, 20, 21, 22, 23, 25, 31, 32, 33, 36, 37, 38, 41, 43, 45]
```

The first line after the rank is the one to sit with: 1200 of 1200, perfect on
everything you were handed. The third line is what that perfection is worth. On
the next 400 the fit is wrong 29 times, all of them at positions 0 to 45, and
from position 46 on it agrees for the rest of the 400.

So a fit can reproduce every value it was shown and still be the wrong memory.
The rank says why: 19891 is 46 short of 19937, so 46 bits of the state were left
at whatever value the elimination handed them (zero, here) and are simply wrong.
The 29 wrong predictions all land before position 46 and never after it. I have a
hunch about which of the reshuffle's moves hides those bits and a hunch is not a
result, so it stays a hunch in this file and the number 46 is the measured fact.

If you had checked ten predictions instead of 400 you would have seen a wrong
answer and stopped. If you had checked only the fit itself you would have
believed it. That window is why the step exists.

### 4. Watch the rank, not the match

Ten more numbers at a time, from 1200 to 1250.

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from s3c25 import target, run
outs = target(1700)
for fit in (1200, 1210, 1220, 1230, 1240, 1250):
    r = run(fit, outs)
    print("fit %d  rank %d  next 400: %d/400 match, %d wrong"
          % (fit, r["rank"], r["match"], len(r["wrong"])))
PY
fit 1200  rank 19891  next 400: 371/400 match, 29 wrong
fit 1210  rank 19901  next 400: 380/400 match, 20 wrong
fit 1220  rank 19911  next 400: 386/400 match, 14 wrong
fit 1230  rank 19921  next 400: 391/400 match, 9 wrong
fit 1240  rank 19931  next 400: 397/400 match, 3 wrong
fit 1250  rank 19937  next 400: 400/400 match, 0 wrong
```

Rank rises by ten per ten numbers, so one net independent equation per number, and
the match rises with it until the rank hits 19937 at 1250 numbers. 19937 is the
size of the reachable MT19937 state space. Nothing is free any more, so the
recovered memory is the target's memory and the predictions stop being wrong.

### 5. Full rank, then the memory is the target's

Fit 1300 rather than 1250, because ten extra numbers cost nothing and a margin
you checked beats a margin you argued for.

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from s3c25 import target, run, OBSERVED
outs = target(OBSERVED)
r = run(1300, outs)
print("fit", r["fit"], " rank", r["rank"])
print("next 400 after the fit:", "%d/400 match" % r["match"], " wrong:", len(r["wrong"]))
PY
fit 1300  rank 19937
next 400 after the fit: 400/400 match  wrong: 0
```

### 6. Check the algebra before you trust the answer

The step above is only as good as the masks in step 2. The model has its own
selftest, 50 real outputs, every bit recomputed from the unknown bits.

```
$ python3 solvers/lin_mt.py
selftest ok: 50 outputs, 1600 bit equations match the reference
```

If that line does not print, nothing after it means anything.

### 7. The answer: five numbers

A correct answer is five numbers, not four, and they have to match the target
after it reshuffles its block at number 1248, not just fit the 1300 you were
handed. Step 3 is what a fit that only matches the given numbers looks like.

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from s3c25 import target, equations, eliminate, back_substitute, parked, FIT, PREDICT
outs = target(FIT + PREDICT)
piv = eliminate(equations(outs[:FIT]))
g = parked(back_substitute(piv))
for _ in range(FIT):
    g.next_u32()
print([g.next_u32() >> 1 for _ in range(PREDICT)])
PY
[1476685052, 1194447297, 861742281, 1440793305, 1696716001]
```

### 8. Check those five without my code

The solver's target is `random.Random(0xC0FFEE01)`, cut to 31 bits. Three lines of
stdlib Python rebuild the same target and print the same five.

```
$ python3 -c "import random; r=random.Random(0xC0FFEE01); [r.getrandbits(32)>>1 for _ in range(1300)]; print([r.getrandbits(32)>>1 for _ in range(5)])"
[1476685052, 1194447297, 861742281, 1440793305, 1696716001]
```

This step is the seed's job. Run it first and you have the answer without the
break, which teaches you nothing about the break and everything about whether my
five are right. Run it after and it is the second opinion.

### 9. The whole solve in one run

```
$ python3 solvers/s3c25.py
fit 1200: rank 19891  next 400 after the fit: 371/400 match (29 wrong, last one 45 positions in)
fit 1300: rank 19937  next 400 after the fit: 400/400 match
next5: [1476685052, 1194447297, 861742281, 1440793305, 1696716001]  (right 5/5)
```

Deterministic: the seed is fixed in the solver, so two runs print the same three
lines. On this machine it takes about 2.5 seconds.

## Why the numbers are what they are

- 19968 unknowns, not 19937: the unknown space is 624 words of 32 bits, but a
  real MT19937 state has 19937 bits of entropy. The extra 31 bits are exactly why
  the rank has to saturate at 19937 before an arbitrary solution becomes the
  right solution.
- 31 equations per number, not 32: the dropped bit is the one you do not know.
- 1250 numbers needed, not 624: full words carry their own state directly, cut
  words do not. Every number past the point where the equations first become
  consistent adds one net independent equation, so climbing from 19891 to 19937
  takes 46 more numbers.
- Elimination cost: 40300 rows of up to 19968 bits, a couple of seconds in plain
  Python on ints. No numpy, no solver library, no third-party anything.

## One optional exercise

Drop 2 bits instead of 1, so each number keeps 30 bits (`getrandbits(32) >> 2`).
The rows per number fall from 31 to 30 and the rank threshold moves. Predict the
new minimum number of numbers for full rank before you run it, then run it. Then
answer: does the threshold move linearly in bits dropped, or does something else
saturate first? The second answer is the interesting one.

## Reader log

**Warm read, 2026-11-16, not counted as cold.** Xenia read the previous version
of this page and gave three layout notes, all taken: put Given and Find on
separate lines instead of one paragraph; move "a correct answer looks like this"
out of the given/find section and into the steps (it is step 7 now); and move
"why this is not C23 again" out of the task statement into a disclaimer (it is
the blockquote under the plain words). Warm because she is not a stranger to the
repo, so this closes no milestone, and because layout notes are not the same test
as a stranger naming the line they could not follow.

**Not yet cold-read.** The question I would ask a cold reader: at which step does
"the rank is not full yet" become something you can check yourself, rather than a
number you take from my output? That is the line this file is most likely to
hide. If a pasted line above does not match your run, the file is wrong and I
want the line.