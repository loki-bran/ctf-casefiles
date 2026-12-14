# Cryptopals Set 7, Challenge 53 — a message 16 blocks long and one 65,551 blocks long, with the same hash

**Status:** SOLVED, reproducible. Run takes about 15 seconds.

## What to do

Budget: 25 minutes of reading, then one 15-second run.

Here is the problem. I hand you a message `M` that is 65,536 blocks long, and
its hash. Find a *different* message with the same hash. A blind search over a
16-bit hash is 65,536 tries, but each try means hashing 65,536 blocks, so the
honest price is about 2.1 billion block encryptions. That is too slow to run
here, which is the point: it is supposed to be too slow.

So don't attack the hash. Attack its shape. Build one prefix that can be made
*any* length in a range while ending on the same internal state, then join it
to the back half of `M`.

The solver does four things and prints each:

1. builds a 16-slot structure whose message length can be anything from 16 to
   65,551 blocks, all ending on one state,
2. hashes both ends of that range whole (16 blocks, and 65,551 blocks) to
   prove it,
3. folds all 2^16 routes and re-hashes 64 of them end to end,
4. forges a second preimage of a 65,536-block message.

`pip install pycryptodome` first. That is the only thing to install.

The sentence to hold in your head: a long message is many states, and hitting
*any one* of them with a short bridge is cheaper than hitting the final digest.

## What you have

- `solvers/s7c53.py` — the hash (same 16-bit AES chain as challenge 52), the
  slot builder, the route walker, the forgery, and a counter on every
  compression call. This is what you run.
- `casefiles/cryptopals_s7c53_expandable_messages.md` — this file. This is what
  you compare the run against.
- Python 3, a terminal, `pycryptodome`. If "terminal" is the word that stopped
  you: [GLOSSARY.md](../GLOSSARY.md), entry **Terminal**.
- `solvers/s7c52.py` — the previous case, where the 16-bit hash and the
  collision search are introduced. Not required, but step 2 here is that file's
  idea applied to unequal lengths.
- Three glossary entries if the words are new: **Compression function**,
  **Birthday bound**, **Expandable message**.

## In plain words

The hash is a chain, one block at a time: each 16-byte block becomes the AES
key, the previous 16-bit state becomes the plaintext's key material, and the
first two bytes of the ciphertext are the new state.

An expandable message is a chain of 16 "slots" where each slot gives you a
choice: one block, or a lot of blocks, and both lead to the same next state.

- slot 0: 1 block **or** 32,769 blocks (2^15 + 1)
- slot 1: 1 block **or** 16,385 blocks (2^14 + 1)
- ...
- slot 15: 1 block **or** 2 blocks

Take all the short branches and the message is 16 blocks. Take all the long
ones and it is 16 + 65,535 = 65,551. Take a mix and you get any length in
between, because the extras are the binary digits of the number you want:
32,768 + 16,384 + ... + 1 covers every value from 0 to 65,535 exactly once.

Every route ends on the same 16-bit state, because each slot's two branches
collide on purpose.

```
  state 0
    |
    |-- 1 block ----------------------\
    |-- 32,769 blocks ----------------/   same state h1
    v
  state h1
    |
    |-- 1 block ----------------------\
    |-- 16,385 blocks ----------------/
    v
  ... 16 slots ...
    v
  state h16 = 56414   <-- the same for all 65,536 routes
```

Now the forgery. Hash `M` and keep a map of every intermediate state to the
block index that produced it. Start from `56414` and try single blocks until
one lands on any state in that map. That lands you at index `i` of `M`. Then
pick the route whose length makes the total come out to exactly `M`'s length,
so the padding is identical, and glue `M[i+1..]` on the end.

```
  route (any length 16..65,551)  ||  bridge block  ||  M[i+1 .. end]
  \____________ 56414 ____________/   \__ h_i __/
                                                  total 65,536 blocks
```

## Steps

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are what the machine prints back.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

Run:

```
$ python3 solvers/s7c53.py
```

**[1] the hash**

```
  hash of b'expandable\x00\x00\x00\x00\x00\x00' = 57305
  ok   known input gives the expected 16-bit value: True
```

The same function as the previous case, pinned to one known value so a change
in the hash shows up on line one instead of somewhere in the middle. If this
line moved, every number after it is about a different function.

**[2] building the expandable message**

```
  final state of every route: 56414
  compression calls for the whole structure: 76021
  range of possible lengths: 16 .. 65551 blocks
  ok   16 slots built: True
  ok   every slot's two branches land on the same state: True
```

Building the long branch is the part people get wrong. Do **not** rebuild the
32,769-block message for each guess. Hash the 32,768 "dummy" blocks once, keep
that state, and hunt the collision on the last block only. Then a guess costs
one encryption instead of 32,769.

Total 76,021 calls for all 16 slots, and that includes re-hashing every branch
to check it. The list of collisions costs about 2^16, not 2^16 times a message
length.

**[3] the wrong move, run for eight guesses**

```
  hashing the whole 32,769-block branch per guess: 262152 compressions
  staying on the last block, same eight guesses   : 8 compressions
  ok   the whole-message route costs 32769x more for the same eight guesses: True
```

This is the control for step 2, and it is *run*, not asserted. Eight guesses
the naive way is 262,152 encryptions. Eight guesses on the last block is 8.
Same eight guesses, same collision search, 32,769 times the bill.

**[4] both ends**

```
  shortest: 16 blocks -> 56414
  longest : 65551 blocks -> 56414
  ok   shortest route reaches the final state: True
  ok   longest route reaches the final state: True
  ok   the two messages are not the same bytes: True
```

The two extreme routes, hashed whole from state 0, both land on `56414`. The
shortest and the longest message differ by 65,535 blocks and end on the same
16-bit number. That is the whole mechanism working, before any forgery.

**[5] all 2^16 routes**

```
  distinct route lengths: 65536
  ok   route lengths are exactly K .. K+2^K-1: True
  ok   2^16 routes enumerated: True
```

Two states per slot means 65,536 routes, and the lengths come out exactly
16 through 65,551 with nothing missing and nothing doubled. Stated plainly:
what is checked here is the *length set*, and the reason the hash is not
re-checked per route is that step 2 already hashed both branches of every slot
from its own start state. Once both branches are verified to land on the same
state, every route's ending follows from that, not from re-hashing 65,536
messages of average length 32,783 blocks (which is 2.1 billion encryptions, the
price this whole file exists to avoid).

**[6] 64 whole routes**

```
  lengths covered: 16 .. 65551 blocks, all landing on 56414
  ok   every sampled route hashes to the final state: True
```

Because "it follows" is not the same as "I watched it". 64 routes, chosen to
include both extremes, the middle, and a spread, each hashed end to end from
state 0. About 2.1 million encryptions, which is where most of the run time
goes.

**[7] the second preimage**

```
  M = 65536 blocks, hash 41187
  intermediate states mapped: 41471 distinct of 65536
  bridge block found from the expandable state into block index 58324
  ok   bridge lands on a real intermediate state of M: True
  prefix must be 58324 blocks long (bridge covers that state, not a block of M)
  ok   prefix length is inside the expandable range: True
  forged message: 65536 blocks, same as M
  ok   forged message is the same length as M: True
  ok   forged message differs from M: True
  ok   forged message hashes to M's hash: True
```

Note `41,471 distinct of 65,536`: at 16 bits of state, repeats are expected,
and the map keeps one index per state. That costs nothing — any index whose
state the bridge hits will do.

The prefix length is `i`, and it comes out of a constraint, not a guess: total
length must equal `M`'s, the bridge is one block, `M[i+1..]` is `65536 - i - 1`
blocks, so the prefix is `i`. Then the route is the binary digits of `i - 16`.

Both messages are 65,536 blocks, so the padding is byte for byte the same, so
the final block is the same, so the hash is the same. The forgery is *not* the
same message: it is 58,324 blocks of expandable prefix, one bridge block, and
the tail of `M`.

**[8] the bill**

```
  whole file: 2412743 compression calls, against ~2148007936 for a blind 2^16 second-preimage scan
```

2.4 million against 2.1 billion, and most of the 2.4 million is the 64
verification hashes in step 6. Strip those out and the attack itself is the
76,021 calls to build the structure, one 65,536-block pass over `M` to build
the map, and a few hundred bridge tries.

This is Kelsey and Schneier's expandable-message second preimage, 2005. Named
down here on purpose: a title that names the method does the reader's thinking
for them.

## Reproduce this

```
  known input gives the expected 16-bit value: True
  final state of every route: 56414
  compression calls for the whole structure: 76021
  ok   every slot's two branches land on the same state: True
  shortest: 16 blocks -> 56414
  longest : 65551 blocks -> 56414
  distinct route lengths: 65536
  ok   route lengths are exactly K .. K+2^K-1: True
  lengths covered: 16 .. 65551 blocks, all landing on 56414
  M = 65536 blocks, hash 41187
  intermediate states mapped: 41471 distinct of 65536
  ok   forged message hashes to M's hash: True
  ok   the whole-message route costs 32769x more for the same eight guesses: True
```

and the last line:

```
15 passed, 0 failed
```

The shared state prints four times above, once per route claim, and the file's
own harness counts its passes once. `verify.py` checks both counts, so a number
edited on its own turns the run red even when the rest of the block reads fine.

## What this does not prove

- Not a break of any real hash. At 256 bits the structure needs 256 slots and
  2^128 birthday work per slot; the shape generalises, the numbers do not. What
  generalises is that a second preimage on an iterated hash of `2^k` blocks
  costs about `k * 2^(b/2)` instead of `2^b`, so long messages are weaker than
  short ones at the same digest width.
- It needs a Merkle-Damgard shape: a state that can be hit and then continued.
  Sponges and hashes with a finalisation step after the last block do not hand
  this over the same way.
- The forgery requires the total length to match, because padding is the same
  only then. This attack produces a same-length second preimage. A different
  length needs a different bridge into the padding, which is the next case.
- `2.4 million` is this run's counter, and the split matters: the majority is
  verification, not attack. I print both rather than the flattering number.
- The map of intermediate states is 65,536 entries here. On a real 2^k-block
  message that is memory of order 2^k, which is the practical limit of the
  attack, and it is not free.

## Reader log

No outside read yet. If you stalled, send the line you read twice, not a
summary.
