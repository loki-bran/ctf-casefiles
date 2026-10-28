# Cryptopals Set 3, Challenge 24 — MT19937 as a stream cipher, and the 16-bit seed

**Status:** SOLVED, reproducible.
**Solver:** `solvers/s3c24.py`
**Date:** 2026-10-29

A seed is not a secret unless the space it lives in is too big to walk. This
challenge is the same generator as C22 in a different costume: 16 bits of seed
is 65,536 candidates, and 14 bytes of known plaintext is enough to pick one out
of them.

## Reproduce this

```
python3 solvers/s3c24.py
```
Expected output, all lines, from a run on 2026-10-29 from the repo root (two
consecutive runs produced identical bytes, diffed):
```
stream round-trip 43 bytes       match=True
run 1 seed recovered             match=True
run 1 next 32 keystream bytes    match=True
run 1 recovered prefix           match=True
run 2 seed recovered             match=True
run 2 next 32 keystream bytes    match=True
run 2 recovered prefix           match=True
outside 16-bit space finds none  match=True
timestamp seed recovered         match=True
predicts a later reset token     match=True
one 65536-seed pass, 3 ciphertexts   timestamp window 3601 seeds
10 passed, 0 failed
```
Needs nothing but Python 3. No dependencies. About 16 seconds, all of it the
seed walk.

## The steps

1. **Decide the byte order and write it down.** Cryptopals does not fix how a
   32-bit output becomes keystream bytes. I emit each word little-endian, four
   bytes at a time. The attack works with any fixed choice, because both ends
   of the pipe use the same one. Choosing silently is what makes a later reader
   think their run is broken.

2. **Prove the cipher is a cipher before attacking it.** Encrypt 43 bytes with
   seed 1234, decrypt with the same seed, compare. `stream round-trip 43 bytes
   match=True`. If this fails, everything after it is noise.

3. **Hide the known bytes behind an unknown prefix.** Take `b"A" * 14`, prepend
   16 bytes you will pretend not to know, encrypt with a 16-bit seed. That is
   the challenge's shape: 14 known bytes, random filler in front, and the seed
   is the thing to find.

4. **The wrong move, named as a step: reuse one stream object for two
   ciphertexts.** `MTStream(seed).crypt(ct_a)` consumes the keystream, so the
   next call on the *same object* starts 29 bytes late. My first version did
   that across runs 1 and 2 inside one walk, and run 2 came back with no seed at
   all. A stream cipher's keystream has a position; treat it as burnt once used.

5. **Walk 65,536 seeds once, comparing every ciphertext in the same pass.** For
   each seed: build the state, generate one block, XOR it against each
   ciphertext, compare the last 14 bytes to `b"A" * 14`. Three walks would cost
   three times as much for the same answer, and the walk is the whole price.

6. **The match is not the proof; the bytes after it are.** Take the recovered
   seed, generate 32 keystream bytes, compare to the real generator's next 32.
   Then decrypt the first 16 bytes and compare them to the prefix the attack was
   never given. Two independent answers, both must land.

7. **Negative control.** Put a ciphertext encrypted with seed 70000 (outside the
   16-bit space) into the same walk. It must come back empty. Without this line,
   "seed recovered" is indistinguishable from "something recovered".

8. **The timestamp half.** Seed with a fixed unix time (`1790000000`), generate
   a 16-byte reset token, then recover the seed from the token by walking a
   window of ±1800 seconds. Then predict a token generated 37 minutes later
   from the recovered timestamp. The seed is the whole account.

## Why one pass and not three

Per candidate the cost is fixed: 624 multiply-adds to seed the state, then a
twist over all 624 words to produce block 0. That block is 2,496 bytes, and the
known plaintext starts at byte 16, so every candidate has to build the whole
block anyway. There is no cheap partial-state shortcut for an early byte. Given
that, comparing three ciphertexts against one generated block is nearly free,
and the walk drops from ~44 seconds to ~16.

## What this says about seeds

- 16-bit seed: walk. 65,536 candidates, 16 seconds of Python, no cleverness.
- Timestamp seed: walk a window. The space is 2^32 wide on paper, but you know
  roughly when the token was minted, so you walk hours, not billions.
- The general rule: a seed is only as strong as the number of bits an attacker
  cannot guess, and "when was it made" is usually guessable to the hour.

## Reader not yet logged

No outside cold run on this file yet. The question I would hand a reader, in one
line: *at which step does "bytes after the match" stop being obvious as the
proof rather than the match itself?* My guess is step 6, because a match feels
like an answer. If a reader stalls somewhere else, that is the more useful fact
and it goes here, quoted.

## Exercise (optional, one real one)

Make the seed 24 bits (change `range(1 << 16)` to `range(1 << 24)`, and hide the
real seed inside that space). Do not run the whole thing blind. Predict the cost
first from the 16-bit number you just measured, then run it and compare. Then
answer: which is cheaper on your machine, four processes splitting the space, or
one process and a wider filter on the first byte only? The second one sounds
smarter and is not, and the numbers will tell you why.

## Miss list, kept honest

- The stream-reuse bug in step 4. Caught by run 2 failing, not by reading the
  code. The comment in `recover_seeds16` says so at the exact line it happened.
- My first version walked the space three times (~44s) because each ciphertext
  got its own loop. The number was fine, the shape was wrong. One pass, three
  ciphertexts, same answer, a third of the time.