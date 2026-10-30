# Cryptopals Set 4, Challenge 25 — Break "random access read/write" AES CTR

**Status:** SOLVED, reproducible. No outside cold read yet.
**Solver:** `solvers/s4c25.py`
**Date:** 2026-10-30

## What to do

Recover the plaintext of the ciphertext, without the key, using the server's own
`edit()` function. Then say exactly how many oracle calls it took, because the
count is the whole point: two calls, zero guessing.

A correct answer looks like this:

1. One call at offset 0 recovers the entire keystream.
2. XOR the keystream against the ciphertext and you get the plaintext back, no
   key needed.
3. The recovered text contains `token=SK-...`.

Recovering the keystream is the answer. Recovering part of it and pattern-matching
the rest is a guess with a lucky ending.

## What you have

One line per item, and what each one is for:

- **The ciphertext, 72 bytes**: the thing you have to read. This is all you start
  with, and you cannot decrypt it directly, because you were not given the key or
  the nonce.
- **The oracle**: a function the server exposes, `edit(ciphertext, offset,
  newtext)`. It changes the plaintext at any offset and hands back the resulting
  ciphertext. It is the tool you are allowed to call, and the only thing in this
  problem that will answer a question.
- **Two calls of that oracle, at most**: that is the budget for the break. If you
  find yourself collecting many ciphertexts and comparing them, you have gone
  past the shape of this one.
- **Not given, on purpose**: the key, the nonce, and the plaintext.

**Words in this file:** ciphertext, plaintext, key, nonce, keystream, XOR, oracle
and byte are all defined in [../GLOSSARY.md](../GLOSSARY.md), in plain words. If
you hit one that is not there, that is a defect in this repo and I want to know
which word.

## In plain words

AES-CTR turns a block cipher into a stream cipher. It encrypts a counter (a
number that goes up by one per block), and the output of that is the
*keystream*. Then the message is XORed against the keystream. That is all it
does:

```
keystream  = AES(key, nonce || 0)  || AES(key, nonce || 1) || ...
ciphertext = plaintext XOR keystream
```

XOR is reversible the same way in both directions, so `plaintext XOR keystream`
gives the ciphertext and `ciphertext XOR keystream` gives the plaintext back.
Whoever has the keystream has the message. Normally that is fine, because
without the key you cannot produce the keystream.

Now the feature. `edit()` lets a caller change plaintext at a given offset. To do
that it has to decrypt the old bytes and re-encrypt the new ones, on the server's
side, where the key lives. So it does this:

```
you say:   "write these bytes of my choosing at offset 0"
server:    decrypt -> old plaintext
           splice in your bytes
           re-encrypt
           hand you back the ciphertext
```

Your bytes XOR keystream becomes the returned bytes. Choose your bytes to be all
zeros and you get the keystream back, untouched:

```
ct                    = ks XOR pt
edit(ct, 0, 00 00 00) = ks XOR 00 00 00 = ks      <- one call
pt                    = ct XOR ks
```

That is the break. Not a statistical attack, not a crib drag, not a key
search. A legitimate feature that answers a question it was never supposed to
answer.

```
ct      : df a0 e4 3d 62 d2 11 4b ...   = ks XOR pt   (what you got)
zeroes  : 00 00 00 00 00 00 00 00 ...   (what you send to edit())
                    |
                    v  edit(ct, 0, zeros)
returned: ac c5 97 4e 0b bd 7f 6b ...   = ks XOR 00  = ks  (NOT ct)
```
**The returned bytes are not the ciphertext bytes, and that difference is the
keystream.** `df` in the first row is `ac` (keystream) XOR `73` (the letter
`s`). Send zeroes and the plaintext drops out of the equation; what comes back
is the bare keystream. Real numbers from this run, first eight bytes: ciphertext
`dfa0e43d62d2114b`, keystream `acc5974e0bbd7f6b`, plaintext
`73657373696f6e20` (that is `session `).

## Reproduce this

```
python3 solvers/s4c25.py
```
Expected output, all lines, from a run on 2026-10-30 from the repo root (two
consecutive runs diffed clean):
```
ciphertext bytes                   72
ciphertext sha256                  414f0c65c02ba623
keystream recovered, 1 edit call   True 
recovered  'session 8841 user=operator token=SK-9f2ab41c7d0e8b55 scope=read audit=on'
non-aligned slice, offset 37       True 
slice bytes 37..61                 '34724424633d676872416fe9ec56bc58e734c051ba1ef8b4'
edit() calls used                  2
token visible in recovered text    True 
run 2, fresh server, same bytes    True 
same msg, different key, no leak   True 
5 passed, 0 failed
```
Needs `pycryptodome` (`pip install pycryptodome`). No other dependency, no data
files. Runs in under a second.

## The steps

1. **Build the cipher first, and prove it round-trips.** `ctr_xor` takes a key,
   an 8-byte nonce and the message, and encrypts block `i` with
   `nonce || i` as counter. Encrypt then decrypt the same bytes and compare.
   If that step does not hold, the attack afterwards is meaningless. This is the
   step people skip to get to the fun part, and it is the step that saves you.

2. **Build the oracle honestly.** `edit()` must decrypt the *whole* ciphertext,
   splice the new bytes at the offset, and re-encrypt the *whole* thing. A short
   version that only handles one block will make the attack work for the wrong
   reason. The bug you are hunting is in the feature as written, not in a
   crippled version of it.

3. **The wrong move, named as a step: go at the ciphertext instead of the
   oracle.** This is CTR with a fixed nonce, so your instinct is right in
   general: crib-drag it, look for spaces and English. Here that is wasted
   effort, and I did it first. The oracle is a free keystream printer, and every
   minute spent treating this like S3C19 is a minute not spent on one call. Ask
   what the *feature* gives you before you attack the cipher.

4. **The call: `edit(ct, 0, bytes(len(ct)))`.** Pass zeros of the same length.
   The return value is the keystream, start to end. `keystream recovered, 1 edit
   call True`.

5. **Check that the recovered keystream is a keystream and not a coincidence.**
   XOR it against the ciphertext and read out the plaintext. It must be a
   sentence-shaped log line, and `token=SK-9f2ab41c7d0e8b55` must be in it. That
   is the PASS line, and it is checked against the plaintext the solver never
   handed to the attack code.

6. **Prove the offset arithmetic actually works, because this is where an
   implementation would differ.** Recover only bytes 37 to 61. Offset 37 is
   *inside* a 16-byte block, so a naive per-block oracle cannot serve it; the
   splice has to be byte-granular. `non-aligned slice, offset 37 True`. Same
   bytes as the full recovery, taken from one partial call. If a reader ever
   wants to know whether the oracle is real, this is the line to run.

7. **Count the calls.** `edit() calls used 2`. The break is not expensive, and a
   case file that hides its own cost is hiding the interesting part: the price
   of the bug is two function calls.

8. **Negative control.** Encrypt the same 32 bytes under a different key. The
   ciphertexts must differ. Without `edit()` and without nonce reuse, CTR is a
   one-time pad and there is nothing to subtract. Without this line, "keystream
   recovered" is indistinguishable from "CTR ciphertexts are all alike", which
   would mean the break was measuring the fixture.

9. **Run it twice.** Second server, fresh instance, same bytes. Deterministic
   output is what lets the published line in step 4 be a check instead of an
   anecdote.

## Why this is a design bug and not a crypto bug

AES is fine here. The nonce is fine. Nothing about the primitive is broken. The
break exists because the API answers "what would the ciphertext be if the
plaintext at this offset were my bytes", and that question, asked of a stream
cipher, hands over the keystream. Any oracle that re-encrypts attacker-controlled
plaintext under the same key and nonce is a keystream printer.

The rule that falls out: **never give a caller an encrypt-with-the-same-key
primitive and call it a convenience.** If you must support edits, hold a MAC over
the ciphertext and refuse to re-issue anything you did not compute yourself, or
re-key.

## Reader log

**No outside cold read yet.** This file has not been handed to anyone who is not
me. The question I would hand a reader, in one line: *at step 5, what makes
"keystream XOR ciphertext reads like a sentence" a check rather than the same
guess you would have made at step 3?* My guess is that step 5 reads like
confirmation and step 8 is the part that is actually load-bearing. If a reader
stalls somewhere else, that fact is more useful and goes here, quoted.

## Exercise (optional, one real one)

Given only `edit()` and a ciphertext **you did not encrypt**, recover the
plaintext of the *last 16 bytes only*, using one edit call that starts at an
aligned offset. Then answer why this still works when offset is block-aligned
and fails to be a one-liner when it is not (hint: step 6). Do not look at
`recover_keystream`'s fallback branch until you have tried it.