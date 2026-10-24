# Cryptopals Set 3, Challenge 18 — Implement CTR (stream cipher mode)

**Status:** SOLVED, reproducible.
**Solver:** `solvers/s3c18.py`
**Date:** 2026-10-22


## Reproduce this

Known misses: none. Round-trip is byte-identical; this one is a build, not a break.
```
pip install pycryptodome
python3 solvers/s3c18.py
```
Expected last lines:
```
round-trip : identical (52/52 bytes)
extra      : 49-byte non-aligned message round-trips under nonce=7
```

## The target
```
L77na/nrFsKvynd6HzOoG7GHTLXsTVu9qvY/2syLXzhPweyyMTJULu/6/kXX0KSvoOLSFQ==
key = YELLOW SUBMARINE, nonce = 0
format = 8 bytes little-endian nonce || 8 bytes little-endian block counter
```

## What CTR actually is
CTR never encrypts the plaintext. It encrypts a **counter block** and XORs the
resulting keystream against the data:

```
keystream_i = AES_ECB(key, nonce_le64 || counter_le64)     # counter = i
ciphertext  = plaintext XOR keystream                       # byte-wise, truncated
```

Decryption is the *same function*: regenerate the keystream, XOR again. No
inverse cipher, no padding. Length is whatever the data is; you just stop when
the data stops.

## The break
Nothing to break, exactly. The whole challenge is a faithful implementation,
and the "attack" is knowing the counter is little-endian and counting *blocks*,
not bytes. Get that wrong and the keystream is garbage.

```
$ python3 solvers/s3c18.py
ciphertext : 2fbee76b...a0e2d215
plaintext  : Yo, VIP Let's kick it Ice, Ice, baby Ice, Ice, baby
round-trip : identical (52/52 bytes)
extra      : 49-byte non-aligned message round-trips under nonce=7
```

Plaintext is a Vanilla Ice lyric (52 bytes), same family as S1C6's
"Terminator X: Bring the noise". Two independent checks:
1. Re-encrypting the recovered plaintext reproduces the original 52/52 bytes.
2. A 49-byte non-block-aligned message round-trips under a different nonce.

## Why this matters (the next room)
C17 was "the cipher was fine, the *padding check* was not." C18 inverts the
lesson: CTR has **no padding to attack**, so that whole class of oracle dies.
But CTR's keystream is pure XOR, so it is trivially **malleable** — flip a bit
in ciphertext, flip the same bit in plaintext, no key needed. And if the same
(nonce, key) pair ever encrypts two messages, the keystream repeats and the
two plaintexts XOR to a known relation. That is C19: break fixed-nonce CTR.
Same category error, different coat: not a broken check, a *reused secret*.

## Dead ends
None. Straight implementation once the counter endianness and block-count
semantics are read carefully off the spec. The only trap is presuming
big-endian counters (what most libraries default to); the spec here is
explicitly little-endian.
