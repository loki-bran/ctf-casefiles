# Cryptopals Set 4, Challenge 28 — length extension on a SHA-1 MAC

**Status:** SOLVED, reproducible. No outside cold read yet.
**Solver:** `solvers/s4c28.py`
**Date:** 2026-10-30

## What to do

You are given a server that authenticates a message with `sha1(secret || message)`
and hands you a tag for any message you name. Get the server to accept a message
you were never given a tag for, one that ends in `&admin=true`. You never learn
the secret, and you may not search for it. You are told one thing: the secret is
16 bytes long.

A correct answer does:

1. Produces a message the server has never tagged, and a tag to go with it.
2. The server accepts that pair.
3. And the message is your original message with extra bytes inserted in the
   middle, where the server itself would have put padding.

## What you have

One line per item, and what each one is for:

- **The server**: computes `sha1(secret || message)` and compares it to a tag.
  It is the only thing that decides right and wrong here.
- **One tagged message**: `user=guest&role=user`, with the tag it was given. This
  is the only tag you ever see. Everything comes out of this one line.
- **The secret's length, 16 bytes**: not the secret. Padding is placed by the
  length, so knowing the length is enough to reproduce the padding.
- **The digest's five words**: `sha1(secret || message)` is 20 bytes, and those
  20 bytes are the internal state of the hash after it finished. Reading them as
  five 32-bit integers is the whole trick.
- **Not given**: the secret, any function that hashes with the secret, or a
  second tagged message. If you ask for two, you get one.

**Words in this file:** hash, digest, MAC, padding, block, state, big-endian are
defined in [../GLOSSARY.md](../GLOSSARY.md). If you hit one that is not there,
that is a defect in this repo and I want to know which word.

## In plain words

A MAC here is just "hash the secret and the message, stick the secret on the
front". The idea is that only the server can compute it, because only the server
has the secret at the front.

That works for hashes that scramble everything in one pass. It does not work for
SHA-1, which chews through the message 64 bytes at a time and carries five
numbers from one block to the next:

```
secret || message             <- the server's input
+ padding                     <- the server inserts this before hashing
= whole number of 64-byte blocks

block 1 -> state -> block 2 -> state -> ... -> the digest IS the last state
```

So the digest you were handed is not a secret. It is a machine reading, taken
after the last block. Hand that reading back as the starting state and you can
keep hashing:

```
server hashed:  secret || message || padding        -> tag
you hash on:                               padding || extra
                ^ from the tag                  ^ yours
```

The only unknown is what the padding looks like in the middle, and that is
mechanical: one `0x80` byte, then zero bytes, then the length of everything
before the padding. The length is `16 + len(message)`, and you were told 16.

The catch, and it is the part people skip: the padding becomes part of the
message. So your forged message is not `message || extra`, it is
`message || padding || extra`, with real `0x80` and zero bytes sitting in the
middle of the string the server will hash. That is why the server's check passes:
it hashes exactly the bytes you give it.

## Reproduce this

```
python3 solvers/s4c28.py
```
Expected output, all lines, from a run on 2026-10-30 from the repo root (two
consecutive runs diffed clean):
```
sha1 matches hashlib:             True
sha1 matches hashlib (2 blocks):  True
server tag bytes:                 6df163dc08d4060f59db9ba5a62e406b1220efee
server accepts the original:      True
glue inserted:                    28 bytes
forged tag:                       68c939e15cd20e69ab20afbe6eb611642c66855a
server accepts the forged tag:    True
tag with one bit flipped:         False
wrong secret length (40):         False
truth check, given the secret:    True
```
Needs nothing but `hashlib` and `struct`. No pycryptodome, no data files. Runs in
under a second.

## The steps

1. **Write SHA-1 yourself, and prove it before you trust it.**
   `sha1 matches hashlib: True` and the two-block line. The attack lives inside
   the compression function, so `hashlib.sha1` cannot be called for the real
   work; but a hand-written hash that disagrees with a known one is not evidence
   about anything. Both lines, or stop. Mine failed on the first run, and the
   failure was a 14-byte secret in a file that claimed 16.

2. **Compute the padding by hand, once.**
   For a 16-byte secret and the 20-byte message, everything before the padding is
   36 bytes. Padding has to bring 36 up to 56 mod 64: that is `0x80`, 19 zero
   bytes, then the 8-byte big-endian bit length. 28 bytes in total, and 36 + 28
   is exactly one block. `glue inserted: 28 bytes` is that number, printed from
   the code and not from my head.

3. **The wrong move, named as a step: try to extend with `message || extra`.**
   Then verify it against the server. It fails, and it has to. The rest of the
   padding block is missing, so as far as SHA-1 is concerned you are hashing a
   block that is still open. If you skip the padding and only append your extra
   bytes, you have invented a different hash function.

4. **Continue the hash from the tag.**
   Split the 20-byte tag into five 32-bit big-endian integers, start the hash
   there, feed it `extra`, and tell it how many bytes have already gone in
   (64 after the padding block). Compute the new digest. That digest is your
   forged tag: `68c939e15cd20e69ab20afbe6eb611642c66855a` on this fixture.

5. **Present the pair.** The message is `message || padding || extra`, the tag is
   what step 4 printed. `server accepts the forged tag: True`. Nothing was
   guessed and the secret was never tested.

6. **Flip one bit of the forged tag.** `tag with one bit flipped: False`. Without
   this line, "accepted" could be a server that says yes to everything.

7. **Guess the secret length wrong, and mean it.**
   `wrong secret length (40): False`. Forty bytes puts the padding block past the
   first 64, so the state you start from is in the middle of a block and the
   continuation is nonsense. Note what this step does *not* prove: a wrong guess
   that stays inside the same 64-byte block still passes, and that is not a bug.
   The padding is zero bytes, so such a guess only changes how many zeros the
   forged message contains. Write this down instead of repeating "length must be
   exact", which is a sentence that will mislead you at the next one of these.

8. **Truth check.** Given the secret, hash the forged message directly and
   compare. `truth check, given the secret: True`. This is the line that says the
   forgery is a real forgery and not a hole in `Server.verify`.

9. **Run it twice.** Same bytes both runs. The published tag above is only a
   check if it is deterministic.

## Why this is an API bug and not a broken hash

SHA-1 is doing what SHA-1 does. Merkle-Damgard hashes carry state between blocks,
that is a design property, not a defect, and it is why SHA-2 and SHA-3 have
length-extension variants of this same puzzle. The bug is the MAC construction:
`hash(secret || message)` hands out the internal state and then invites you to
start from it.

The rule that falls out: **never build a MAC as `hash(secret || message)`.** Use
HMAC, which hashes the secret on both sides and cannot be extended from a given
tag. Or use a length-independent construction. Or, at minimum, stop trusting any
MAC algorithm you have not looked at the construction of.

## Reader log

**No outside cold read yet.** This file has not been handed to anyone who is not
me. The question I would hand a reader, in one line: *at step 4, how would you
know the twenty bytes you were handed are the hash's state and not just a
random-looking answer?* My guess is that the honest answer is "I would not know
from the file alone, I would trust the sentence". If a reader stalls somewhere
else, that fact is more useful and goes here, quoted.

## Exercise (optional, one real one)

The fixture secret is 16 bytes. Change it to 15 bytes, without editing
`solvers/s4c28.py`, and work out what the forged message and forged tag become.
The padding count changes and the block count does not. Then check it against the
server. If you have to edit the solver to answer, note which line you would have
had to change: that is the line where the length assumption lives.