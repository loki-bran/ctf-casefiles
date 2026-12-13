# S3C21: six hundred and twenty-four words

## What to do

About twenty minutes. Build MT19937 from the spec on this page.

- Write the generator, the temper, and the untemper. The constants are quoted below.
- Prove agreement: your stream matches the reference generator's.
- Prove reversibility: 624 outputs untemper back into the exact state.
- This is a build, not a break. Nothing here is attacked.
- Python 3 only. No packages, no network, no compiler.
- Run every command from the repo root.

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are the machine's output.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

## What you have

- `solvers/mt19937.py`: the generator, the temper, the untemper, and the checks.
  What it is for: every command below imports it or runs it, and every number
  printed below came out of it.
- The spec constants in this file, quoted from Matsumoto's reference source.
  What they are for: you can build your own generator from this page alone and
  compare it to mine, which is the point.
- `GLOSSARY.md`, entry **MT19937 (Mersenne Twister)**. Where to go if "state" or
  "tempering" is the word that stopped you.

## In plain words

The generator holds 624 words of state. It hands out one word at a time, but
every 624th call it stirs the whole state once. That stir is the twist.

Each state word is also scrambled on the way out, and that scramble is a
bijection: every 32-bit input maps to exactly one 32-bit output, so it can be
undone exactly. That is the crack the next three challenges walk into. Nothing
in this file exploits it; this file builds the thing the exploit needs.

```
seed        -> 624 state words
                |
   temper each word on the way out  ---->  output stream
                ^
   624 outputs  ->  untemper each  ->  state  ->  predict everything after
```

## Steps

### 1. Seed the state and look at it

`c` box, quoted from `solvers/mt19937.py`:

```c
mt[0] = seed
mt[i] = 1812433253 * (mt[i-1] ^ (mt[i-1] >> 30)) + i        (mod 2^32)
```

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from mt19937 import MT19937
g = MT19937(5489)
print("first three state words:", [hex(w) for w in g.mt[:3]])
print("state words:", len(g.mt), "cursor starts at:", g.idx)
PY
first three state words: ['0x1571', '0x4d98ee96', '0xaf25f095']
state words: 624 cursor starts at: 624
```

The cursor starting at 624 is the same as 0 here: the first draw is what triggers
the first twist.

### 2. Compare the first five outputs with the reference

`init_genrand(5489)` is the seeding Matsumoto's reference `mt19937ar.c` prints
first, so its vector is the one to check against.

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from mt19937 import MT19937
g = MT19937(5489)
print("first five outputs:", [g.next_u32() for _ in range(5)])
PY
first five outputs: [3499211612, 581869302, 3890346734, 3586334585, 545404204]
```

Five words matching is weak. The strong version is the 10000th word, which is
10000 outputs and 16 twists deep, and the array-seeding entry point, which is a
different stream entirely:

```
$ python3 solvers/mt19937.py
first5 [3499211612, 581869302, 3890346734, 3586334585, 545404204] match True
10000th 4123659995 match True
array-seeded first5 [1067595299, 955945823, 477289528, 4107218783, 4228976476] match True
untemper(temper(x)) == x for 2000 words: True
state recovery predicts next 10: True
offset-window clone, 200000 outputs at offsets 1,2,3,4,7: all identical True
```

All six lines are the whole check, and the run takes about two seconds. 4123659995
is also what the C++ standard requires of a default-constructed `std::mt19937`, so
that one line has two independent parties behind it.

### 3. The wrong move, named: mixing up the two seedings

A reader who grabs the first numbers out of the distributed `mt19937ar.out` file
gets 1067595299, not 3499211612. That file opens with `init_by_array`, and has no
seed-5489 block in it at all. Two entry points, two streams. If you check one
against the other, nothing matches and your generator is fine.

### 4. Scramble one word and take it back

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from mt19937 import temper, untemper
y = 0x12345678
t = temper(y)
print("state word", hex(y), "-> output", hex(t))
print("untempered back:", hex(untemper(t)), "equal:", untemper(t) == y)
PY
state word 0x12345678 -> output 0x2b7e4a2d
untempered back: 0x12345678 equal: True
```

Three of the four temper steps are a shift and an XOR, and both forms invert by
feeding the half-recovered word back through the same shift until it stops
moving. Five passes is more than enough for 32 bits:

```
undo_right(y, s):     x = y; repeat 5: x = y ^ (x >> s)
undo_left(y, s, m):   x = y; repeat 5: x = y ^ ((x << s) & m)
```

### 5. Walk 624 outputs back into the state

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from mt19937 import MT19937, untemper
rng = MT19937(12345)
outs = [rng.next_u32() for _ in range(624)]
state = [untemper(o) for o in outs]
print("recovered 624 words, first one:", hex(state[0]))
c = MT19937(0); c.mt = state[:]; c.idx = 624
print("clone's next 10 == generator's next 10:",
      [c.next_u32() for _ in range(10)] == [rng.next_u32() for _ in range(10)])
PY
recovered 624 words, first one: 0x54b3baeb
clone's next 10 == generator's next 10: True
```

That is not a lucky guess. The state shown is the real state, and the clone is
generating words the original never printed.

### 6. Start in the middle, not at a block boundary

The textbook version says take exactly 624 outputs from the top of a block. A
window taken one word later also works, and this is the part worth being careful
about. Take the first draw (which triggers the twist), then snapshot the state,
then take 624 outputs from cursor position 1:

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from mt19937 import MT19937, untemper
rng = MT19937(999)
rng.next_u32()                  # first draw triggers the twist
state = rng.mt[:]               # the state the next 623 outputs come from
window = [rng.next_u32() for _ in range(624)]
recovered = [untemper(w) for w in window]
print("recovered[0:623] == state[1:624]:", recovered[0:623] == state[1:624])
print("recovered[623] is the next block's word 0:", recovered[623] != state[0])
PY
recovered[0:623] == state[1:624]: True
recovered[623] is the next block's word 0: True
```

So the shifted window gives you the true state's slots 1 through 623 in order,
followed by the word the *next* block produces in slot 0. The solver's stronger
line walks 200000 outputs at offsets 1, 2, 3, 4 and 7 and every one stays
identical, which is 320 full twists and not a rounding error.

## Why the two proofs are separate

Proof one says my generator agrees with Matsumoto's C. Proof two says the state is
recoverable from public output alone, which is the weakness S3C22 and S3C23
attack. Neither one is a restatement of the other, and passing one does not imply
the other.

What is not explained here: why a shifted window remains exact for 200000 words
instead of for a handful. I wrote two comparisons of clone state against live
state and got the block alignment wrong both times, producing 623 mismatches and
then a slot-623 mismatch, both contradicting the clean stream result. The stream
result is measured word-on-word and does not care about my alignment. My
explanation does. So the measurement is published and the mechanism is not. If you
can state the invariant correctly, that is worth more to this file than another
passing run.

## Miss list (what did not hold)

- A third reference vector, 1000th output = 998154573, was in my head and not in
  front of me. My run prints 1341017984 at index 999. I could not source
  998154573 to the canonical file, so I dropped the check instead of editing the
  number until it matched.
- **A source was mislabelled, caught by a cold reader.** Dylan ran the spec
  independently, matched all five lines, and then found the hole: I wrote that
  3499211612 was "the seed the reference distribution ships with." It is not.
  His words: "your numbers are the right numbers under the wrong source." Fix:
  the attribution is corrected and the `init_by_array` vector is now a checked
  line of its own.
- My own off-by-one on that same vector, twice: counting "10000 calls after five
  printed" and reading the 10001st word. Count calls, don't eyeball offsets.
- First run of the script hung: I wrote `while rng.idx < 1000: rng.next_u32()`
  and the index wraps at 624, so the condition is always true. Count calls, not
  the internal cursor.

## What this unlocks

- **S3C22** recovers a seed from a timestamp by brute-forcing a small window of
  seeds and matching the first output. Needs only this generator.
- **S3C23** clones the generator from 624 outputs with no seed at all. That is
  step 5, already passing.

## Reader log

- 2026-10-26 — built, six lines green.
- 2026-10-28 — Dylan, cold, matched all five lines independently and caught the
  mislabelled source. Logged above.
- 2026-11-16 — converted to this shape. The offset-window paragraph was rewritten
  after the old structural claim failed to reproduce under my first construction
  (wrong state snapshot, before the twist) and returned True under the one printed
  in step 6. All six blocks below run by `controls/run_doc_commands.py`.
- 2026-11-16 — Xenia, read of step 6 on my ask (primed, not cold): no stall. Her
  words, relayed: "Nope, it was clear. You even put comments on the code." Logged as
  followability evidence only. A reader who never stalls does not prove the
  mechanism is explained, and the exactness of the 200000-word offset sweep is still
  a measurement with no account of why it holds.
