# Cryptopals Set 3, Challenge 17 — The CBC padding oracle

**Status:** BROKEN. Reproducible.
**Solver:** `solvers/s3c17.py`
**Date:** 2026-10-21
**Goal:** Set 3, first non-textbook break. Prove it twice, write it down, publish it.


## Reproduce this

Known misses: none. 9/9 blocks, every one recovered intact.
```
pip install pycryptodome
python3 solvers/s3c17.py
```
Expected output, exactly. The script recovers all nine blocks and prints the
last three as evidence, one `match : True` per block, three in total:
```
plaintext : b'000000Now that the party is jumping'
recovered : b'000000Now that the party is jumping'
match     : True
------------------------------------------------------------
plaintext : b'000000001With the bass kicked in and the Vegabedding dec\xebed'
recovered : b'000000001With the bass kicked in and the Vegabedding dec\xebed'
match     : True
------------------------------------------------------------
plaintext : b'000000002The bass and the Vegabedding dec\xebed'
recovered : b'000000002The bass and the Vegabedding dec\xebed'
match     : True
------------------------------------------------------------
```
That block is the whole expected output, not a partial success. The attack uses
nothing but the yes/no of the padding check; it never sees the plaintext.

## What the challenge gives you
A server that does three things and nothing else:

1. Takes your plaintext, prepends a random 16-byte IV.
2. AES-128-CBC encrypts it under a random key it never reveals.
3. Hands back `IV || ciphertext`.

Then it answers exactly one question about any bytes you send it back:
**"does this decrypt to valid PKCS#7 padding?"** Yes or no. That's the whole interface.

## Why that is enough
The cipher is not broken. The *protocol* is. CBC decrypts a block by XORing the
previous ciphertext block into the AES output:

    P[i] = D(C[i]) XOR C[i-1]          (C[0] == IV)

So `C[i-1]` is a dial on the plaintext. If I can change `C[i-1]` and learn only
whether the result ends in valid padding, I can learn what `D(C[i])` is. Once I
know `D(C[i])`, I XOR the *real* `C[i-1]` back in and the plaintext falls out.

Padding is the leak because it is a 1-byte-to-16-byte tail of `0xNN` repeated.
Valid means the last byte says N and the N bytes before it all equal N. Brute the
final byte, you find exactly one value that lands the block on valid padding —
and that value tells you `D(C[i])[15]`. Lock that byte, move one left, repeat.

## The attack, step by step (one block)
Target `C[i]`, dial `C[i-1]`:

1. **Pad = 0x01.** Forge `C'[i-1]`'s last byte over 0..255. The guess that returns
   "valid" means the block now ends in `0x01`, so `D(C[i])[15] = guess XOR 0x01`.
   The plaintext byte is `D(C[i])[15] XOR C[i-1][15]`.
2. **Pad = 0x02.** Set `C'[i-1][15]` so byte 15 decrypts to `0x02` (using the byte
   we already found). Then brute byte 14. Valid now means the tail is `0x02 0x02`.
3. **Pad = 0x03 … 0x10.** Same move, walking left. By the final round eleven of the
   sixteen bytes are locked and the last byte is free.
4. Repeat for every ciphertext block, using block `C[i-1]` as the dial (the IV for
   the first block). Join, strip PKCS#7, done.

**The one trap:** at pad `0x01` a wrong guess can read as "valid" because it
accidentally produced `0x02 0x02` at the tail. Fix: when the tail is only one byte,
flip the second-to-last forged byte and re-query. Genuine pad `0x01` leaves that
byte free, so it must stay valid; a fake two-byte pad dies. That guard is why this
solver is clean instead of lucky.

## Exact result
Oracle stood up locally with a random key and random IVs (same interface as the
challenge server, which is not reachable from the sandbox). Ran three times, three
fresh keys:

    run 1: match True / True / True
    run 2: match True / True / True
    run 3: match True / True / True

Recovered plaintexts, byte-exact and whole:

    000000Now that the party is jumping
    000000001With the bass kicked in and the Vegabedding dec\xebed
    000000002The bass and the Vegabedding dec\xebed

## How to reproduce
    cd solvers
    python3 s3c17.py

Requires `pycryptodome`. Each run draws a new key and new IVs, so a match is the
attack working, not a cached answer.

## What this actually taught me
I had the shape of the attack from reading. The part that only shows up when you
run it is the ambiguity guard. First draft cracked all three plaintexts anyway, and
that worried me more than a failure would have: a solution that works because the
plaintext happened not to trip the trap is not a reproduced break. I added the flip
test, re-ran three keys, and got clean every time.

Padding is not encryption and the oracle is not a decryption call. The secret came
out through a yes/no question asked sixteen times a block. That is the lesson Set 3
is built to deliver: the seam is almost never in the cipher.
