# S3C23: 624 numbers were the whole machine

## What to do

- Job: 624 consecutive numbers off an MT19937, and the seed is kept from you.
- Those numbers are the machine. Rebuild it, then predict past the reshuffle.
- One file runs it: `solvers/s3c23.py`, the harvest, the rebuild and the checks.
- `Clone.from_outputs(observed)` is the rebuild; steps 2 to 5 import it.
- You need `python3` and nothing else. No packages, no network, no compiler.

`$` starts a command you type. Unmarked lines under it are the machine's output.
A `c`-tagged box is the target's source quoted. The picture is a drawing.

## What you have

- `solvers/s3c23.py`: the harvest, the rebuild and the checks. What it is for: step
  6 runs it whole, and steps 2 to 5 import `Clone` out of it.
- `solvers/mt19937.py`: the generator itself, plus `temper` and `untemper`. What it
  is for: `untemper` is the one function the whole break hangs on.
- `GLOSSARY.md`, entry **MT19937 (Mersenne Twister)**. Where to go if "state",
  "temper" or "twist" is the word that stopped you.

## In plain words

The machine holds 624 numbers in its belly and hands out one per call, each with a
scramble painted over it. The scramble is reversible, so every number you see can
be turned back into the raw number behind it. Hand it 624 numbers in a row and you
are not holding 624 clues. You are holding the entire belly, one number per slot.

So build your own copy, load that belly into it, and it keeps saying the same
numbers. The seed never comes into it.

The one catch: your 624 numbers came from a belly that has already been handed
out. Tell your copy the belly is spent, or it reshuffles before it speaks and every
number it predicts arrives one reshuffle late.

```
real machine    [ m0 m1 ... m623 ]  --hands out-->  n0 n1 ... n623  --> reshuffle
                        \\
                         \\ undo the scramble, one output at a time
                          \\
your machine    belly = [ m0 m1 ... m623 ]
                cursor = 624            <- "spent, reshuffle before speaking"

                predicts  n624 n625 ...  and matches the real machine
```

## Steps

### 1. Collect 624 numbers and nothing else

The real generator is seeded with `0x5EEDCAFE`. That number never reaches you.

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from mt19937 import MT19937, N
target = MT19937(0x5EEDCAFE)
observed = [target.next_u32() for _ in range(N)]
print("words collected:", len(observed))
print("first three:", observed[:3])
PY
words collected: 624
first three: [3273693575, 2122604091, 1118133257]
```

624 is not a round number chosen for convenience. It is the size of the belly, and
the generator gives out exactly one slot per call.

### 2. Take the scramble off one number

Start with one word so you can see the round trip. `untemper` inverts the four
steps of `temper`, and `temper` applied again gives your input back.

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from mt19937 import MT19937, N, temper, untemper
target = MT19937(0x5EEDCAFE)
observed = [target.next_u32() for _ in range(N)]
state = [untemper(o) for o in observed]
print("observed[0]   ", observed[0])
print("untempered    ", state[0])
print("retempered    ", temper(state[0]))
print("round trip:", temper(state[0]) == observed[0])
print("state words recovered:", len(state))
PY
observed[0]    3273693575
untempered     2257730952
retempered     3273693575
round trip: True
state words recovered: 624
```

If that round trip fails for you, stop here and read the `untemper` entry in
`GLOSSARY.md`. Everything after this step is built on it.

### 3. The wrong move, named: leave the cursor at zero

The belly you just built has all 624 slots full and none of them used. A fresh
generator starts with `idx = 0`, and copying that habit is the mistake this case
is really about. Watch both settings against the same 1000 real words:

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from mt19937 import MT19937, N, untemper
target = MT19937(0x5EEDCAFE)
observed = [target.next_u32() for _ in range(N)]
actual = [target.next_u32() for _ in range(1000)]
state = [untemper(o) for o in observed]
wrong = MT19937(0); wrong.mt = state[:]; wrong.idx = 0
right = MT19937(0); right.mt = state[:]; right.idx = N
w = [wrong.next_u32() for _ in range(1000)]
r = [right.next_u32() for _ in range(1000)]
print("idx = 0    matches:", sum(a == b for a, b in zip(w, actual)), "of 1000")
print("idx = 624  matches:", sum(a == b for a, b in zip(r, actual)), "of 1000")
PY
idx = 0    matches: 0 of 1000
idx = 624  matches: 1000 of 1000
```

Zero, not "a bit off". A reshuffle mixes words 397 apart, so one late twist does
not spoil the tail of the output; it spoils all of it, from the first number.

### 4. Predict a thousand words

With the cursor set right, rebuild from the numbers alone and compare against the
real machine word for word.

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from mt19937 import MT19937, N
from s3c23 import Clone
target = MT19937(0x5EEDCAFE)
observed = [target.next_u32() for _ in range(N)]
clone = Clone.from_outputs(observed)
predicted = [clone.next_u32() for _ in range(1000)]
actual = [target.next_u32() for _ in range(1000)]
print("next 1000 match:", predicted == actual)
print("word 625:", predicted[0], actual[0])
print("word 1248:", predicted[623], actual[623])
PY
next 1000 match: True
word 625: 1733174375 1733174375
word 1248: 2200189594 2200189594
```

### 5. Cross the second reshuffle

Your 1000 predictions contain one reshuffle at index 624, which is overall word
1249. That word is the boundary check: a copy that only memorised 624 numbers
instead of rebuilding the machine cannot produce it.

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from mt19937 import MT19937, N
from s3c23 import Clone
target = MT19937(0x5EEDCAFE)
observed = [target.next_u32() for _ in range(N)]
clone = Clone.from_outputs(observed)
predicted = [clone.next_u32() for _ in range(N + 1)]
actual = [target.next_u32() for _ in range(N + 1)]
print("overall word 625:  ", predicted[0], actual[0])
print("overall word 1249: ", predicted[N], actual[N])
print("both match:", predicted[0] == actual[0] and predicted[N] == actual[N])
PY
overall word 625:   1733174375 1733174375
overall word 1249:  2792585597 2792585597
both match: True
```

### 6. The whole thing, and a second seed

```
$ python3 solvers/s3c23.py
observed words              624
clone == target, next 1000  match=True
predicted[0] 1733174375  actual[0] 1733174375
overall word 625, predicted[0] match=True
second twist, predicted[624] match=True
second run, seed 1          match=True
```

Two consecutive runs print the same six lines; nothing here is random. The last
line is the one that matters: a second target seeded with `1`, a second window of
624 words, the same attack. One seed passing could be luck. Two is a method.

## Why the seed never comes up

Brute-forcing `0x5EEDCAFE` over 2^32 seeds is the first thing I reached for, and
it is the expensive way to answer a question the numbers already answer. 624
outputs *are* the belly. After `untemper` the search space is one candidate.

The related trap is trusting the untempered words as output. They are the belly
*before* a reshuffle. Printing them plainly gives numbers that look like MT19937
output and are not, which is what step 3 catches.

## Exercise (optional, one real one)

Shift the recovered belly by one slot before loading it: `state[1:] + [0]`,
cursor 624, then count matches over 1000 words. Write down the number you get.
It is not 999. Explain to yourself why the reshuffle makes a nearly-right belly
fail exactly like a wrong one.

## Reader log

- 2026-10-28: built. 624 outputs, rebuild, 1000 words matched, second seed green.
- 2026-11-16: converted to this shape. Six typed steps, every block run by
  `controls/run_doc_commands.py`.
- 2026-11-16: the solver's old check line said "second twist block, word 625".
  That label was wrong by a whole block: `predicted[0]` is word 625 and
  `predicted[624]` is word 1249. The check itself was always right, the name on it
  was not, and a reader comparing labels would have gone hunting a bug that did
  not exist. Now printed as two lines, `overall word 625` and `second twist`.
- No outside reader yet. The question worth asking: at which step does the
  `idx = 624` line stop being obvious?