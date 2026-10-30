# S5C39: Implement RSA. Then watch it sign something nobody signed

## What to do

Take about 40 minutes. Build RSA with no library, then use your own
implementation to forge a signature you were never given the key for.

Run one solver and read its output line by line. The line that matters is in
step 3, and it is labelled as the wrong move on purpose: multiplying two
ciphertexts multiplies the plaintexts, and the same trick turns two signatures
into a third one that verifies, on a message nobody signed.

Standard library only. Nothing to install.

The sentence to hold in your head: `(m^e)^d = m` makes encryption work, and
`(c1*c2)^d = m1*m2` is the same property being a liability. Padding hides the
second one from an attacker. It does not remove it, and it adds no integrity.

## What you have

- `solvers/s5c39.py` -- the whole thing: key generation on pinned primes, a
  textbook encrypt/decrypt, the malleability attack, and PKCS#1 v1.5 padding
  with its checks. Every number it claims, it prints. This is what you run.
- `casefiles/cryptopals_s5c39_rsa_implement.md` -- this file. This is what you
  compare the run against.
- Python 3 and a terminal. If "terminal" is the word that stopped you:
  [GLOSSARY.md](../GLOSSARY.md), entry **Terminal**.
- Three glossary entries, if any of these are new words: **Modular inverse**,
  **Malleability**, **Padding (PKCS#1 v1.5)**.

## In plain words

RSA is three numbers and two directions:

```
pick primes p, q          (here: pinned, 512 bits each, so two runs match)
n = p * q                 publish n            (1024 bits)
e = 65537                 publish e
d = e^-1 mod lcm(p-1,q-1) keep d               ("the inverse of e")

message m  --(c = m^e mod n)-->  c  --(m = c^d mod n)-->  m
```

The whole security claim is that there is no fast way to get `d` from `(n, e)`,
because that would mean factoring `n`.

The whole problem is that `^e mod n` is a *multiplication-friendly* map:

```
c1 = m1^e          c2 = m2^e
c1 * c2 mod n  =  (m1*m2)^e       <- x^e * y^e = (xy)^e, still mod n

so  decrypt(c1 * c2)  =  m1 * m2
```

An attacker who can neither factor `n` nor decrypt anything can still pick two
ciphertexts and hand back a third that decrypts to a number of his choosing
(times whatever the other messages were). The receiver has no way to tell.

```
what the attacker does:            c1 * c2 mod n
what the receiver sees:            a perfectly valid ciphertext
what it decrypts to:               m1 * m2, which nobody wrote
```

PKCS#1 v1.5 padding is the standard answer: before encrypting, the message is
placed inside a block whose front bytes are random and unknown.

```
0x00 0x02 |  random nonzero bytes ("PS")  | 0x00 | message
   2 bytes |      at least 8            | 1 byte |
```

Now the attacker's `c1*c2` decrypts to a product of two *padded* blocks, which
is not a padded block at all, so it is rejected. That is what padding buys.
It is not what [3] claims: [5] shows padding is happy to bless corruption.

## Reproduce this

Step 1. Run it, from the repo root.

```
python3 solvers/s5c39.py
```

Expected output, pasted from the run (not retyped):

```
[1] keygen on pinned primes
  ok   P probable prime: True
  ok   Q probable prime: True
  ok   P is the seed's own output: True
  ok   Q is the seed's own output: True
  ok   P != Q: True
  n = 1024 bits, e = 65537, d = 1023 bits
  ok   200 random round-trips: 200

[2] textbook RSA: no padding, so the map is a function of the message
  ok   m = 123456789 round-trips: 123456789
  c(123456789) starts 80a567d36fe18e69
  ^ the same every run, because nothing random went into it

[3] the wrong move: multiplying two ciphertexts multiplies the plaintexts
  ok   dec(c1*c2 mod n) == 6, attacker never saw d: 6
  ok   dec(c(12345)*c(2)) == 24690: 24690
  So a ciphertext is not a sealed box. Anyone can turn a number the
  receiver will read into twice that number, without the key.
  Same hole, signature side: a signature is m^d, and ^d is multiplicative.
  ok   verify(forged) == 111*222: 24642
  The attack is the multiply. The two signatures had to come from
  somewhere; after that, m = 24642 arrives signed and nobody signed it.

[4] PKCS#1 v1.5 padding: 0x00 0x02 || random nonzero PS || 0x00 || msg
  ok   block is 128 bytes: 128
  ok   PS length for a 16-byte message: 109
  ok   PS has no zero byte: True
  ok   unpad(EM) == message: b'meet at the pier'
  ok   two encryptions of the same message differ: True
  ok   both still decrypt to the message: True
  That difference is the whole defence against [3]: you cannot predict
  what dec(c*2) does, because the padding is unknown to you.

[5] what the padding check catches, and what it blesses
  ok   rejected: first byte 0x01  (first byte not 0x00)
  ok   rejected: block type 0x01 (signature block)  (block type not 0x02 (this is a signature block))
  ok   rejected: no separator at all  (no 0x00 separator)
  ok   rejected: PS of 4 bytes only  (PS shorter than 8 bytes)
  ok   rejected: wrong length  (bad length)
  ok   byte flipped inside PS still unpads to the same message: b'meet at the pier'
  ok   byte flipped in the message silently returns a different message: True
  No integrity. A valid padding check is not a valid proof of anything.

[6] limits, stated rather than papered over
  - This proves nothing about the sender. It is encryption only.
  - v1.5 is broken in practice, but not by [3]: by the fact that a
    server which says 'bad padding' or 'bad length' answers one bit
    per query. An attacker walks the plaintext out in ~2^16 of those.
    That attack is not implemented here; it is the next challenge.
  - Real use: RSA-OAEP. Encryption alone is still not a signature.

23 passed, 0 failed
```

If you get `0 passed, 23 failed` or a traceback, check you are in the repo root
(`ls solvers/s5c39.py` answers) and that `python3 --version` is 3.8 or newer.
`pow(e, -1, m)` needs 3.8.

Step 2. Read the first block, and notice what the two seed lines are for.

`P` and `Q` are hex constants at the top of the file. Constants are exactly the
thing you should not trust in someone else's solver: a prime could be chosen to
have a weakness, or be used twice. So the file rebuilds both from a seed string
on every run and compares:

```
  ok   P is the seed's own output: True
```

That line says the pins are derived, not picked. If you want to check it by
hand, the recipe is in the `prime_from_seed` docstring: hash `"loki s5c39 p|0|0"`
and `"loki s5c39 p|0|1"`, concatenate, force the top and bottom bit, test for
prime. A real keygen draws those primes from `os.urandom` instead. Pinned here
only so your run and mine print the same numbers.

Step 3. This is the wrong move. Do not skip it.

```
[3] the wrong move: multiplying two ciphertexts multiplies the plaintexts
  ok   dec(c1*c2 mod n) == 6, attacker never saw d: 6
```

You multiply two ciphertexts, someone else decrypts the result, and out comes
the product. Two lines down the same thing with real numbers: `c(12345)` times
`c(2)` decrypts to `24690`. Then the same attack on the signature side:
`verify(forged) == 111*222: 24642`.

The reason this is the wrong move rather than a footnote: it is what a
"we don't need padding, the key is 1024 bits" decision actually ships. The
attacker never factors anything. He does one multiply.

Step 4. Padding, and the one thing it really does.

```
  ok   PS length for a 16-byte message: 109
  ok   two encryptions of the same message differ: True
```

128-byte block, 16-byte message, so `PS` is `128 - 16 - 3 = 109` bytes. Those
109 bytes are new every time. That randomness is the whole answer to step 3:
when the attacker multiplies `c1*c2`, the result decrypts to `(padded block 1)
* (padded block 2)`, and that is garbage with overwhelming probability, not a
block starting `0x00 0x02`. He cannot aim.

Step 5. What the check catches, and what it blesses.

Five malformed blocks, each rejected with the exact reason. Then two lines that
are the point of the step:

```
  ok   byte flipped inside PS still unpads to the same message: b'meet at the pier'
  ok   byte flipped in the message silently returns a different message: True
```

Corrupt a padding byte and the check shrugs, because the structure is still
valid and PS is thrown away anyway. Corrupt the message and the check also
shrugs, and hands back different bytes. Padding validates *shape*, never
*content*. There is no integrity in here anywhere.

Step 6. The limit worth stating out loud, because it is the next challenge:

The v1.5 break that matters is not step 3. It is that the check can only
produce a yes or a no, and a server that answers that question is a one-bit
oracle. Around 2^16 of those walks out a whole plaintext. That is Bleichenbacher
1998, it is why nobody should write `if padding_error: return 500` to a client,
and it is [Set 6, C47] on my list, not this file.

Step 7. Check it is the same twice.

```
python3 solvers/s5c39.py > /tmp/a.txt
python3 solvers/s5c39.py > /tmp/b.txt
diff /tmp/a.txt /tmp/b.txt && echo identical
```

Expected:

```
identical
```

That is not an accident and it is not because padding is deterministic (it
isn't: step 4 prints `two encryptions of the same message differ: True`). It is
because nothing random is ever printed. Every line is a length, a boolean, or a
byte comparison. A solver whose output changes on every run teaches you nothing
about whether your run was right.

## The honest limits of this file

- It is encryption, not a signature scheme. Step 3's signature half exists to
  show that `^d` is multiplicative in both directions, not to advocate signing
  with `pow(m, d, n)`. Real signatures pad with a hash, and the pigeonhole
  argument for why the padding must be a hash is the interesting part.
- 1024-bit `n` is small by modern standards (2048 is the floor). Nothing here
  depends on the size; nothing here is a factoring demo, because nothing here
  factors anything.
- One padding scheme, no OAEP. v1.5 is in the file because the challenge names
  it and because its weakness is the next rung.

## One thing to try

Make step 3 fail on purpose. In `pkcs1_unpad`, delete the `em[0] != 0x00` and
`em[1] != 0x02` checks, then encrypt `b"meet at the pier"` twice and try to
predict which bytes the product of the two ciphertexts decrypts to. You will
find you can predict its *length*, and nothing else. Write down which of the
two defences you just removed: the redirection of multiplying ciphertexts
(step 3) or the silent acceptance of corrupted messages (step 5). They are
different defences and only one of them was ever in the padding check.

## Reader log

Nobody outside has cold-read this file yet. When someone does, their first stuck
line goes here, verbatim, next to what I changed. Relayed words are labelled
relayed, not quoted.
