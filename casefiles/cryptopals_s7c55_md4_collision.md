# Cryptopals Set 7, Challenge 55 — two different blocks, one fingerprint

## What to do

Get MD4, an old hash function, to hand back the same fingerprint for two
different messages. The technical name for that fingerprint is a digest, and
here it is 128 bits, which is 16 bytes. Then check it with a second copy of MD4
that I did not write, because a collision found by my own possibly broken hash
proves nothing.

What it costs:

- one file to read, one command to run
- about ten seconds of machine time
- no network, no data files
- `pip install pycryptodome` if it is not already installed
- optional only: rebuilding the search from scratch takes about 45 seconds and
  needs `gcc`. Everything else runs without a compiler.

The point is not that MD4 is broken. Everyone knows that. It is that "broken"
is a claim with a number under it, and this file is the number.

## What you have

- `data/s7c55_pair.txt` — the two blocks, 16 words each, and the trial count
  that produced them. This is the result. It is small enough to read.
- `solvers/s7c55.py` — the checker. Hashes both blocks with pycryptodome's MD4
  and with my own RFC 1320 implementation and compares all four digests. Also
  counts what a random search would cost, so the wrong move is measured.
- `solvers/s7c55_search.c` — the search that FOUND the pair, written from
  Dobbertin's 1998 paper. Needs a C compiler and about 20 seconds per run.
- `verify.py` — runs the checker and compares its output, character for
  character, against what the next section prints.
- `GLOSSARY.md` — if a word in this file stops you, it is probably in there.

## In plain words

MD4 eats a message 64 bytes at a time. Each 64-byte block gets stirred into a
128-bit state by 48 numbered steps, and the state at the end is the digest. The
promise of a hash is that the only way to hit a given digest is to guess the
input. A collision breaks that promise from the other end: find two inputs that
land on the same digest, without caring which digest.

Guessing cannot do it. A random pair collides with probability 1/2^128, so you
would need about 2^64 blocks before guessing even gets likely. That is more
blocks than there is time.

The attack works instead by choosing the input to steer the STATE. Round 1 is
almost linear, so one can ask: what input bits make the state after step 19
differ from a second message's state in only a couple of known bit positions?
That is a local, solvable problem. Once both messages reach step 20 with states
that differ by exactly two known bits, the remaining 16 steps either erase that
difference or they do not, and the difference erases about once in 4 million
tries. Four million tries is affordable. 2^64 is not.

```
  message 1:   m[0..15]                        64 bytes
                   |
    round 1 (steps 1-11)   solver picks the words backwards so that ...
                   |
    steps 12-19            ... both messages arrive at step 20 in states that
                           differ at exactly two known bit positions
              message 1 -> state S
              message 2 -> state S xor {1<<25, 1<<5}    (same 32-bit words,
                   |                                     except word 12 + 1)
    steps 20-35            state difference either cancels to zero (~2^-22)
                   |       or survives, in which case this trial is thrown away
                   v
              identical 128-bit digest
```

Read it as: the first half decides WHERE the two runs are allowed to differ,
and the second half is a filter that accepts about one run in four million.

## Steps

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are what the machine prints back.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

### 1. Run it

```
$ python3 solvers/s7c55.py
```

You get about twenty lines. The rest of this section is what each block means.

### 2. The two blocks differ in one byte

```
  block 1: 79058e5ad5aace5ec02203298594cb646e8579abec82afef240a5fa69a890820fc22cfac92afcd2a72c37475278d17ea8e01815869706974f9bfffff039f674c
  block 2: 79058e5ad5aace5ec02203298594cb646e8579abec82afef240a5fa69a890820fc22cfac92afcd2a72c37475278d17ea8f01815869706974f9bfffff039f674c
  bytes differing: 1 (at [48]), one word-12 increment
  ok   the two blocks are 64 bytes: True
  ok   the two blocks differ: True
```

Sixty-three bytes are identical, one byte is one higher, and that byte is the
low byte of word 12. That is not a lucky coincidence: the attack is constructed
so the two messages differ only by `+1` in word 12. If you were handed a
"collision" that differed in fifty bytes you should be more suspicious, not
less, because you would have no idea why.

### 3. An implementation that is not mine agrees

```
  pycryptodome md4(block 1): e1df06152f867c3e48b836b8a2ef6860
  pycryptodome md4(block 2): e1df06152f867c3e48b836b8a2ef6860
  ok   an independent implementation agrees they collide: True
```

This is the only line that makes the claim real. My own MD4 could be wrong in
the same way both times and still agree with itself. pycryptodome's MD4 was
written by someone else, and it is the one to trust here.

### 4. My implementation has to agree too, or I do not know why it worked

```
  my own md4 (RFC 1320) block 1: e1df06152f867c3e48b836b8a2ef6860
  my own md4 (RFC 1320) block 2: e1df06152f867c3e48b836b8a2ef6860
  ok   my implementation agrees with the independent one: True
```

A search is only meaningful if you know which hash it is searching against. My
RFC 1320 implementation in `solvers/md4_lib.py` was checked against
pycryptodome at eleven input lengths and on a million-byte input before it was
used for anything. The full digest is in the S7C55 notes on my feed.

### 5. What it cost

```
  compressions spent finding it: 10506100
```

10,506,100 trials, at about 2^23.3. The paper's estimate for the second half
of the attack is about 2^22, and this run was slower than the estimate. Not by
an order of magnitude, but the estimate is an average and this was one run. The
number to remember is the shape: 4 million, not 2^64.

### 6. The wrong move, measured

```
  wrong move: 1000000 random 64-byte pairs hashed, 0 collisions; expected 2.9e-33
  ok   random pairs do not collide by chance, at any affordable count: True
```

This is the thing you are NOT allowed to do: hash random pairs until two agree.
One million pairs ran and found nothing, and the expected number of collisions
in that run was 2.9e-33. The zero is not evidence of anything. It is a clock,
and it says you could run this until the machine died and expect the same zero.
This is the worst kind of control, because it always passes. It is included as
the measurement of why the structural attack is necessary, not as a test of it.

### 7. Reproduce the collision rather than just checking it

```
$ python3 solvers/s7c55.py --search
```

This compiles `solvers/s7c55_search.c` and runs it twice from a fixed seed. It
takes about 45 seconds and finds the same pair, at the same trial count, on
both runs:

```
  ok   search rerun 1 reproduced the committed pair: True
  ok   search rerun 2 is byte-identical to rerun 1: True
```

Two identical runs are the minimum bar. A search that finds a different pair on
each run might be trustworthy; a search whose output you cannot predict is one
you cannot debug when it breaks.

### 8. Check it yourself

```
$ python3 solvers/s7c55.py | tail -1
6 passed, 0 failed
```

Then the machine check, which compares the whole output against this file:

```
$ python3 verify.py s7c55 | tail -1
1 passed, 0 failed, 0 skipped, 1 cases
```

## Reproduce this

```
  block 1: 79058e5ad5aace5ec02203298594cb646e8579abec82afef240a5fa69a890820fc22cfac92afcd2a72c37475278d17ea8e01815869706974f9bfffff039f674c
  block 2: 79058e5ad5aace5ec02203298594cb646e8579abec82afef240a5fa69a890820fc22cfac92afcd2a72c37475278d17ea8f01815869706974f9bfffff039f674c
  bytes differing: 1 (at [48]), one word-12 increment
  ok   the two blocks are 64 bytes: True
  ok   the two blocks differ: True
  pycryptodome md4(block 1): e1df06152f867c3e48b836b8a2ef6860
  pycryptodome md4(block 2): e1df06152f867c3e48b836b8a2ef6860
  ok   an independent implementation agrees they collide: True
  my own md4 (RFC 1320) block 1: e1df06152f867c3e48b836b8a2ef6860
  my own md4 (RFC 1320) block 2: e1df06152f867c3e48b836b8a2ef6860
  ok   my implementation agrees with the independent one: True
  compressions spent finding it: 10506100
  ok   padding is identical for both, so the full-message digests collide: True
  wrong move: 1000000 random 64-byte pairs hashed, 0 collisions; expected 2.9e-33
  ok   random pairs do not collide by chance, at any affordable count: True
6 passed, 0 failed
```

## Notes

Robustness note, because it is the honest edge of this case: `data/s7c55_pair.txt`
is a recorded result, and the fast mode verifies it. The search that produced it
is `solvers/s7c55_search.c`, and it is only re-run when you ask for `--search`.
If the C search ever stopped reproducing the pair, `--search` would go red and
the fast mode would still be green. That is stated here rather than left for you
to find, because a case file that quietly makes its hardest check optional is
the failure mode this repo keeps producing.

The attack implemented here is Dobbertin's (FSE 1996, published in the Journal
of Cryptology 1998), not Wang's message-modification attack that the challenge
text points at. I picked it because the paper is public, the differential is
fully described in it, and it produces a single-block collision in seconds
instead of requiring a condition table I would have had to trust rather than
derive. The trade is that this is an implementation of someone else's published
attack, not a new break, and the case file should not be read as claiming
otherwise.

## One exercise

The pair collides on one block. The digest of the padded message collides too,
and step 3 checks that the padding blocks are identical. Change one byte of
block 1 at position 0 instead of 48, and predict what happens to the digests
before you run it. Then run it. If the digests still matched, the whole attack
would be worthless, and knowing which byte is load-bearing is the difference
between repeating a result and understanding it.
