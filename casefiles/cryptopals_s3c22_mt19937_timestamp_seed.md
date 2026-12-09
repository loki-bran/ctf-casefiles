# S3C22: the clock was the seed

## What to do

- Job: someone seeded MT19937 with the clock and handed you one word off the
  stream. The timestamp makes the seed un-narrowed, not unknown.
- Walk the seeds one hour either side of a guess: `window seeds: 7201`,
  `hits: [1729999999]`, and step 2 prints `the hit is the real seed: True`.
- One match is a filter, not proof. Step 3 narrows the comparison to the low 12
  bits and gets `12-bit matches: 5`, `killed by word 2: 4`.
- One file runs it: `python3 solvers/s3c22.py` prints `4 passed, 0 failed` and
  `window 7201 seeds`.
- You need `python3` and nothing else. No packages, no network, no compiler.

`$` starts a command you type. Unmarked lines under it are the machine's output.
A `c`-tagged box is the target's source quoted. The picture is a drawing.

## What you have

- `solvers/s3c22.py`: the harvest, the window walk, the confirmation and the
  negative control. What it is for: step 6 runs it whole, and every other step
  imports one function out of it.
- `solvers/mt19937.py`: the generator it seeds. What it is for: `MT19937(seed)`
  plus `next_u32()` is the only thing the walk needs.
- `GLOSSARY.md`, entry **MT19937 (Mersenne Twister)**. Where to go if "seed" or
  "state" is the word that stopped you.

## In plain words

MT19937 is a random number machine. Hand it a seed and it produces a long strip of
numbers that look random; hand it the same seed twice and you get the same strip.
Here the seed was the clock, so you do not have to guess it blindly: start your own
copy at every clock time within an hour of the guess and see which start reproduces
the number you were given.

One number lining up is weak. Inside 7201 starts you expect a chance match about
7201 times in 4.3 billion, which is rare and still not zero. The proof is plural:
take the start that matched, ask it for the next eleven numbers, and compare them
against the strip you kept. All eleven landing is what turns a guess into an answer.

```
real machine    seed = 1729999999  (a clock time)
                strip: n0 n1 n2 n3 ... n11     <- you are handed n0 only

your machine    for t in 1730003599-3600 .. +3600:   (one hour either side)
                    if first_number(t) == n0:
                        candidate = t

candidate   ->  strip: n0 n1 n2 n3 ... n11    <- must match the strip you kept
                                 ^^ the other eleven are the proof
```

## Steps

### 1. Harvest one output

Seed the real generator with the timestamp `1729999999` and take twelve words. Only
the first one gets handed over.

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from s3c22 import outputs_from
real_seed = 1729999999
stream = outputs_from(real_seed, 12)
print("you are handed:", stream[0])
print("kept back:", len(stream) - 1, "words")
PY
you are handed: 2827650602
kept back: 11 words
```

### 2. Walk the window

The guess is one hour off, and the window is one hour either side, which is wide
enough to contain the truth and small enough to be a for-loop.

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from s3c22 import outputs_from, recover_seed
real_seed = 1729999999
stream = outputs_from(real_seed, 12)
guess, window = real_seed + 3600, 3600
hits = recover_seed(stream[0], guess, window)
print("window seeds:", 2 * window + 1)
print("hits:", hits)
print("the hit is the real seed:", hits == [real_seed])
PY
window seeds: 7201
hits: [1729999999]
the hit is the real seed: True
```

### 3. The wrong move, named: stop when a seed matches

A 32-bit word filters 7201 candidates down to one, so the match looks like an
answer. Here is the same walk with only the low 12 bits of the word compared, so a
chance collision is forced and you can watch it happen:

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from s3c22 import outputs_from, MT19937
real_seed = 1729999999
stream = outputs_from(real_seed, 12)
mask = (1 << 12) - 1
weak = stream[0] & mask
hits = [s for s in range(real_seed, real_seed + 7201)
        if (MT19937(s).next_u32() & mask) == weak]
killed = [s for s in hits if outputs_from(s, 2)[1] != stream[1]]
print("12-bit matches:", len(hits))
print("killed by word 2:", len(killed))
PY
12-bit matches: 5
killed by word 2: 4
```

Four of those five were never the seed. The full 32 bits makes collisions invisible
rather than absent, which is why the match is step 2 and the answer is step 4.

### 4. Predict what comes after

Generate from the recovered seed and compare words 1 through 11 against the real
stream, then skip a thousand and compare the word after that.

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from s3c22 import outputs_from, recover_seed
real_seed = 1729999999
stream = outputs_from(real_seed, 12)
recovered = recover_seed(stream[0], real_seed + 3600, 3600)[0]
mine = outputs_from(recovered, 12)
print("word 1 of each:", mine[1], stream[1])
print("next 11 equal:", mine[1:] == stream[1:])
print("after 1000 skips:", outputs_from(recovered, 1001)[999],
      outputs_from(real_seed, 1001)[999])
PY
word 1 of each: 3895219484 3895219484
next 11 equal: True
after 1000 skips: 3954423654 3954423654
```

### 5. Negative control

An output from a seed a million away must find nothing in the same window.
Without this, "recovered in three seconds" is indistinguishable from "recovered
anything in three seconds".

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from s3c22 import outputs_from, recover_seed
other = outputs_from(1729999999 + 10 ** 6, 1)[0]
print("output from a seed a million away:", other)
print("hits in the same window:", recover_seed(other, 1729999999 + 3600, 3600))
PY
output from a seed a million away: 96665702
hits in the same window: []
```

### 6. The whole thing, as the solver runs it

```
$ python3 solvers/s3c22.py
seed recovered                 match=True
predicts next 11               match=True
predicts after 100 skips       match=True
outside window finds none      match=True
window 7201 seeds

4 passed, 0 failed
```

Two consecutive runs print the same bytes. The cost is printed as the size of the
search, not as seconds, because a stopwatch line never compares byte for byte.

## Why the window is the whole trick

MT19937's seeding is cheap: 624 multiply-adds to build the state, then one temper
per word on the way out. Walking 7201 seeds is a few seconds of Python, so an hour
either side of a guessed timestamp costs nothing. Widen it to a year and the same
code takes hours, which is why this is called a timestamp attack and not a general
one.

The first output is a filter, not a proof. Same shape as the padding oracle: one
yes/no answer from the target is enough to decrypt a block, but only because it is
asked thousands of times and the answers are checked against each other.

## What this unlocks

- **C23**: clone the generator from 624 outputs with no seed at all. Already
  carried inside `solvers/mt19937.py` and published in the C21 case file as the
  state-recovery line, so it is not a separate case here.
- **C24**: MT19937 as a stream cipher with a recovered key. Needs this plus C23,
  and neither is the hard part.

## Exercise (optional, one real one)

The window is one hour either side. Set `window = 86400` (a day either side,
172801 seeds), run it, and note the wall time. Then answer one question: at what
window size does the walk stop being free on your machine? That number is why
timestamp seeds are a bad idea, and it is your machine's number, not mine.

## Miss list, kept honest

- I printed a stopwatch line with the seconds in it first. That breaks the rule the
  repo runs on: two runs have to compare byte for byte, and a stopwatch never does.
  The line is now the search size, `window 7201 seeds`.
- My first draft folded the C23 state-recovery check into this case. It is already
  published under C21, so adding it again would have made a duplicate case look
  like a new break.

## Reader log

- 2026-10-28: built, one output, window walk, confirmation and control green.
- 2026-11-16: converted to this shape. Six typed steps, every block run by
  `controls/run_doc_commands.py`. No outside reader yet.