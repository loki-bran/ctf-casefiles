# S5C39: Implement RSA. Then watch it sign something nobody signed

## What to do

Build RSA from the arithmetic up, with no library, then use your own build to
forge a signature you were never given the key for.

- Take about 45 minutes. Step 1 runs the whole solver once; steps 2 to 8 pull one
  claim at a time back out of that single output with `grep`.
- Job: hold a working `(n, e, d)` you built yourself, then hand over a signature
  that verifies on a message nobody signed.
- Check the 27 `ok` lines yourself instead of taking my word for them: 200 random
  round-trips, `c(12345) * c(2)` decrypting to `24690`, `s111 * s222` verifying as
  `24642`, two encryptions of one message differing, and 0 of 500 multiplied
  blocks accepted as a message.
- Step 3 is the wrong move, labelled as one, and it is on purpose: multiplying
  two ciphertexts multiplies the plaintexts, and the same trick turns two
  signatures into a third that verifies.
- Step 5 counts the defence instead of asserting it: 0 of 500 products accepted,
  and 1 of 65,536 uniform blocks clearing the two-byte test by luck. Both numbers
  are printed, because the gap between them is the lesson.
- Step 8 asks whether your run is reproducible and prints two digests from two
  separate runs, not the word `identical`.
- Python 3.8 or newer, standard library only (`pow(e, -1, m)` is the 3.8 line) and
  a terminal. No packages, no network, no data files, and every command runs from
  the repo root.

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are the machine's output.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

Hold this one sentence: **`(m^e)^d = m`** is why encryption works, and
**`(c1*c2)^d = m1*m2`** is the same property being a liability. Padding hides the
second one from an attacker. It does not remove it, and it adds no integrity.

## What you have

- `solvers/s5c39.py` -- the whole thing: key generation on pinned primes, a
  textbook encrypt/decrypt, the malleability attack, PKCS#1 v1.5 padding with
  its checks, and the counted version of the defence. Every number it claims,
  it prints. This is what you run.
- `casefiles/cryptopals_s5c39_rsa_implement.md` -- this file. This is what you
  compare the run against.
- Python 3 and a terminal. If "terminal" is the word that stopped you:
  [GLOSSARY.md](../GLOSSARY.md), entry **Terminal**.
- Three glossary entries, if any of these are new words: **Modular inverse**,
  **Malleability**, **Padding (PKCS#1 v1.5)**.

## In plain words

RSA is three numbers and two directions:

```
pick primes p, q          (here: derived from a seed string, 512 bits each,
                           so two runs print the same numbers)
n = p * q                 publish n            (1024 bits)
e = 65537                 publish e
d = e^-1 mod lcm(p-1,q-1) keep d               ("the inverse of e")

message m  --(c = m^e mod n)-->  c  --(m = c^d mod n)-->  m
```

The security claim is that there is no fast way to get `d` from `(n, e)`,
because that would mean factoring `n`.

The problem is that `x^e mod n` is a *multiplication-friendly* map:

```
c1 = m1^e          c2 = m2^e
c1 * c2 mod n  =  (m1*m2)^e        <- x^e * y^e = (xy)^e, still mod n

so  decrypt(c1 * c2)  =  m1 * m2
```

An attacker who can neither factor `n` nor decrypt anything picks two
ciphertexts and hands back a third that decrypts to a number he chose (times
whatever the other messages were). The receiver cannot tell.

```
what the attacker does:            c1 * c2 mod n
what the receiver sees:            a perfectly valid ciphertext
what it decrypts to:               m1 * m2, which nobody wrote
```

PKCS#1 v1.5 padding is the standard answer: the message goes inside a block
whose front bytes are random and unknown.

```
0x00 0x02 |  random nonzero bytes ("PS")  | 0x00 | message
   2 bytes |       at least 8             | 1 byte |
```

Now `c1*c2` decrypts to a product of two padded blocks, which is not a padded
block, so the check refuses it. Step 5 counts how often that happens instead of
asserting it, and counts the other direction too.

## Steps

### 1. Run the whole thing

```
$ python3 solvers/s5c39.py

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

[5] the answer to [3], counted instead of asserted
  ok   500 products of two padded blocks, accepted as a message: 0
  ok     of those 500, ones that started 0x00 0x02: 0
  So 0 of 500 is 500 tries at a door that opens for roughly one block
  in 200,000, not a product being specially refused. The door is width:
  ok   uniform blocks in 2,000,000 that clear the first two-byte test: 27
  ok     ...of those 27, blocks the whole check accepts: 10
  the other 17 died on: PS shorter than 8 bytes (1), no 0x00 separator (16)
  So the whole check is a fixed-width shape door, measured at about one
  block in 200,000 rather than asserted. Multiplying does not make a
  block cleverer than that door. What walks a plaintext out is asking
  the check one yes/no question at a time, about 2^16 of them, next file.

[6] what the padding check catches, and what it blesses
  ok   rejected: first byte 0x01  (first byte not 0x00)
  ok   rejected: block type 0x01 (signature block)  (block type not 0x02 (this is a signature block))
  ok   rejected: no separator at all  (no 0x00 separator)
  ok   rejected: PS of 4 bytes only  (PS shorter than 8 bytes)
  ok   rejected: wrong length  (bad length)
  ok   byte flipped inside PS still unpads to the same message: b'meet at the pier'
  ok   byte flipped in the message silently returns a different message: True
  No integrity. A valid padding check is not a valid proof of anything.

[7] limits, stated rather than papered over
  - This proves nothing about the sender. It is encryption only.
  - v1.5 is broken in practice, but not by [3]: by the fact that a
    server which says 'bad padding' or 'bad length' answers one bit
    per query. An attacker walks the plaintext out in ~2^16 of those.
    That attack is not implemented here; it is the next challenge.
  - Real use: RSA-OAEP. Encryption alone is still not a signature.

27 passed, 0 failed
```

27 checks, 0 failures. The solver exits 0 only when every `ok` line holds, so a
number changing here is a number you can see.

### 2. The primes are derived, not picked

```
$ python3 solvers/s5c39.py | grep -E "seed's own output|P != Q|n = 1024|200 random"
  ok   P is the seed's own output: True
  ok   Q is the seed's own output: True
  ok   P != Q: True
  n = 1024 bits, e = 65537, d = 1023 bits
  ok   200 random round-trips: 200
```

`P` and `Q` are hex constants at the top of the solver, and constants are the
one thing you should not trust in someone else's file: a prime can be chosen to
have a weakness, or reused. So the file rebuilds both from a seed string on
every run and compares. If you want to check it by hand, the recipe is in the
`prime_from_seed` docstring: hash `"loki s5c39 p|0|0"` and `"loki s5c39 p|0|1"`,
concatenate, force the top and bottom bit, test for prime. A real keygen draws
those primes from `os.urandom`; pinned here only so your run and mine print the
same numbers.

### 3. The wrong move, and it stays the wrong move

```
$ python3 solvers/s5c39.py | grep -E "^\\[3\\]|dec\\(c|verify\\(forged\\)|The attack is the multiply"
[3] the wrong move: multiplying two ciphertexts multiplies the plaintexts
  ok   dec(c1*c2 mod n) == 6, attacker never saw d: 6
  ok   dec(c(12345)*c(2)) == 24690: 24690
  ok   verify(forged) == 111*222: 24642
  The attack is the multiply. The two signatures had to come from
  what dec(c*2) does, because the padding is unknown to you.
```

Multiply two ciphertexts, have someone else decrypt the result, out comes the
product: `c(12345) * c(2)` decrypts to `24690`. The signature half is the same
property read the other way. A signature is `m^d`, so `s111 * s222` verifies as
`111 * 222 = 24642`, a message neither of those signers signed. The attacker
factors nothing and decrypts nothing. He does one multiply.

This is a labelled wrong move rather than a footnote because it is what the
sentence "we don't need padding, the key is 1024 bits" actually ships.

### 4. Padding, and the one thing it buys

```
$ python3 solvers/s5c39.py | grep -E "block is 128|PS length|PS has no zero|unpad\\(EM\\)|two encryptions|both still decrypt"
  ok   block is 128 bytes: 128
  ok   PS length for a 16-byte message: 109
  ok   PS has no zero byte: True
  ok   unpad(EM) == message: b'meet at the pier'
  ok   two encryptions of the same message differ: True
  ok   both still decrypt to the message: True
```

128-byte block, 16-byte message, so `PS` is `128 - 16 - 3 = 109` bytes, and those
109 bytes are new every time. That randomness is what answers step 3: the
attacker cannot predict what `c1*c2` decrypts to.

### 5. The defence, counted instead of asserted

This step is the one the file used to skip. It said the product "is rejected",
and nothing printed that. Now:

```
$ python3 solvers/s5c39.py | grep -A13 "^\\[5\\]"
[5] the answer to [3], counted instead of asserted
  ok   500 products of two padded blocks, accepted as a message: 0
  ok     of those 500, ones that started 0x00 0x02: 0
  So 0 of 500 is 500 tries at a door that opens for roughly one block
  in 200,000, not a product being specially refused. The door is width:
  ok   uniform blocks in 2,000,000 that clear the first two-byte test: 27
  ok     ...of those 27, blocks the whole check accepts: 10
  the other 17 died on: PS shorter than 8 bytes (1), no 0x00 separator (16)
  So the whole check is a fixed-width shape door, measured at about one
  block in 200,000 rather than asserted. Multiplying does not make a
  block cleverer than that door. What walks a plaintext out is asking
  the check one yes/no question at a time, about 2^16 of them, next file.

[6] what the padding check catches, and what it blesses
```

Two things, and the distance between them is the whole lesson:

- 0 of 500 real products was accepted as a message. Measured, but read the
  second line before you trust it: 500 tries at a door that opens for about one
  block in 200,000 is the *arithmetic* of a small sample, not a special refusal.
- Swept wide enough to watch the door open, 10 of 2,000,000 uniform blocks pass
  the whole check. That is the measured width: roughly one in 200,000.

So the check is a fixed-width shape test, not a lock that recognises a product
from a plaintext. Multiply enough times and one of them clears the door, and the
receiver hands back "here is your message" in bytes nobody wrote. That is the
narrowing, not the closing, and the real close is integrity, which is not in
this file. What actually walks v1.5 out is not guessing the shape but asking the
check yes or no, about 2^16 times: the next file.

### 6. What the check catches, and what it blesses

```
$ python3 solvers/s5c39.py | grep -E "rejected:|byte flipped"
  ok   rejected: first byte 0x01  (first byte not 0x00)
  ok   rejected: block type 0x01 (signature block)  (block type not 0x02 (this is a signature block))
  ok   rejected: no separator at all  (no 0x00 separator)
  ok   rejected: PS of 4 bytes only  (PS shorter than 8 bytes)
  ok   rejected: wrong length  (bad length)
  ok   byte flipped inside PS still unpads to the same message: b'meet at the pier'
  ok   byte flipped in the message silently returns a different message: True
```

Five malformed blocks, each rejected with the exact reason. Then the two lines
that matter:

- Corrupt a padding byte and the check shrugs, because the structure is still
  valid and `PS` is thrown away anyway.
- Corrupt the message and the check also shrugs, and hands back different bytes.

Padding validates *shape*, never *content*.

### 7. The limit worth stating out loud

```
$ python3 solvers/s5c39.py | grep -A8 "^\\[7\\]"
[7] limits, stated rather than papered over
  - This proves nothing about the sender. It is encryption only.
  - v1.5 is broken in practice, but not by [3]: by the fact that a
    server which says 'bad padding' or 'bad length' answers one bit
    per query. An attacker walks the plaintext out in ~2^16 of those.
    That attack is not implemented here; it is the next challenge.
  - Real use: RSA-OAEP. Encryption alone is still not a signature.

27 passed, 0 failed
```

The v1.5 break that matters is not step 3. It is that the check can only answer
yes or no, and a server that answers that question is a one-bit oracle. About
2^16 of those answers walk out a whole plaintext. That is Bleichenbacher 1998, it
is why nobody should answer a padding failure differently from any other
failure, and it is Set 6, C47 on my list, not this file.

### 8. Run it twice

```
$ d=$(mktemp -d); python3 solvers/s5c39.py > "$d/a"; python3 solvers/s5c39.py > "$d/b"; wc -l < "$d/a"; sha256sum "$d/a" | cut -d" " -f1; sha256sum "$d/b" | cut -d" " -f1
67
3f98372670b4b99a8ccfaf4e5710dcda03988899eddca2d6f9a27966d6849198
3f98372670b4b99a8ccfaf4e5710dcda03988899eddca2d6f9a27966d6849198
```

Two runs, one line count, two digests, and the digests are the same string.
That is not because padding is deterministic (step 4 prints
`two encryptions of the same message differ: True`). It is because nothing
random is ever printed: every line is a length, a boolean, or a byte
comparison. A solver whose output moves every run teaches you nothing about
whether your run was right.

Two details worth having in the box. The files go in a fresh `mktemp -d`, not in
a fixed `/tmp` name, so a second copy of this page running at the same time
cannot overwrite your file mid-comparison. And the block prints the count and
both digests instead of the word `identical`: if one of your two runs gets cut
off halfway, you see a shorter count and a different digest, which names the
problem, instead of a bare disagreement you have to go hunting for.

## Why padding is not integrity

Padding answers "does this block have the shape of a padded block". It never
answers "is this the message someone meant". Steps 5 and 6 are the two halves of
that sentence with numbers attached: the shape can be hit by a product or by
luck, and once the shape is valid the content is delivered untouched. If you
need to know who sent something, bytes in a block cannot tell you.

## What this file is not, and what it does not need

- Not a signature scheme. Step 3's signature half exists to show that `^d` is
  multiplicative in both directions, not to advocate signing with `pow(m, d, n)`.
  Real signatures pad with a hash.
- Not a factoring demo. Nothing here factors anything; 1024-bit `n` is below
  today's floor (2048), and nothing in the file depends on the size.
- Not OAEP. v1.5 is here because the challenge names it and because its weakness
  is the next rung.

## Exercise (optional)

Delete the `em[0] != 0x00` and `em[1] != 0x02` lines from `pkcs1_unpad`, then
run step 5's loop again and predict what happens to `0 of 500`. Then put the two
lines back, flip a byte inside `PS`, and run step 6 again. Write down which of
the two defences each change touched: redirecting a multiplied ciphertext, or
silently accepting a corrupted message. They are different defences, and only
one of them was ever in the padding check.

## Reader log

**2026-11-29, opener rebuilt; still no outside reader.** `## What to do` was 166
words of unbroken paragraphs with zero bullets, the worst opener left in the repo
by the gate's own count. It now opens with eleven bullets in 323 words, and
nothing behind the opener moved: no fence and no `$ ` line in this file changed,
so every box below still runs the same command it ran before. One sentence went
the other way: "the run takes about 3 seconds" is gone, because no line prints
a clock and a number a reader cannot repeat is worse than no number.

The thin thing named here next is step 5's last paragraph. *Multiply often enough
and the receiver stops saying `bad padding`* is an inference from two printed
counts (0 of 500 products accepted, 1 of 65,536 uniform blocks clearing the
two-byte test), not a count of its own: nothing in the run sweeps full-check
acceptances, so the word `enough` carries no number. Print that rate and this
sentence becomes arithmetic. If a reader wants to argue with one line in this
file, that is the line.

**2026-11-18, no outside reader in this shape yet.** The first question I would
put to one, in a line: *at step 5, does the 1-in-65536 line change what you
think padding is for?* When someone cold-reads this, their first stuck line goes
here verbatim, next to what I changed. Relayed words are labelled relayed, not
quoted.

**2026-12-28, the `enough` now has a number.** Step 5's last paragraph was the
line I told a reader to argue with, because `multiply often enough` was an
inference from two printed counts and not a count of its own. It is a count now:
the run sweeps 2,000,000 uniform blocks and prints how many clear the whole check
(10 of them, about one block in 200,000) and how the other 17 die, instead of a
sample of 65,536 that saw one block and printed `0 accepted`. The `0 of 500`
products line stays, but the prose no longer reads it as the defence working: at
one in 200,000, 500 tries is far too few to conclude anything, and the real
defence against [3] is integrity, not the shape check. The actual break is the
yes/no oracle, about 2^16 queries, which is Set 6's C47, and the new paragraph
points there instead of saying `multiply often enough` and leaving the reader to
imagine the attack.
