# S5C40: E=3 broadcast. Three ciphertexts, one root that happens to be exact

## What to do

Take about 30 minutes. One message is encrypted to three people who all chose
e = 3. You hold the three ciphertexts and the three public keys. Recover the
message byte for byte, without any private key.

Run one solver and read its output line by line. Step 3 is the dead end,
labelled as the wrong move on purpose: you cannot root a single ciphertext.
Step 4 is the trick. Step 6 explains why three and not two, and step 7 tests a
popular piece of folklore and finds it false at these sizes.

Standard library only. Nothing to install.

The sentence to hold in your head: `m^3` is bigger than any one modulus and
smaller than all three multiplied. One ciphertext is a leftover. Three together
are the number itself.

## What you have

- `solvers/s5c40.py` -- three keys derived from pinned seeds, one 122-byte
  message, CRT written out by hand, integer cube root written out by hand.
  Every number it claims, it prints. This is what you run.
- `casefiles/cryptopals_s5c40_rsa_broadcast.md` -- this file. This is what you
  compare the run against.
- Python 3 and a terminal. If "terminal" is the word that stopped you:
  [GLOSSARY.md](../GLOSSARY.md), entry **Terminal**.
- Three glossary entries, if any of these are new words: **RSA**, **Modulus**,
  **Integer root**.

## In plain words

RSA encryption is `c = m^e mod n`. `mod n` means: keep subtracting n until the
number fits under n. Nothing is lost, but the number wraps, and undoing the
wrap is what the private key does.

With three different moduli and e = 3:

```
        m = the message, as one big integer
        |
        |  m^3  is 2925 bits
        |
   +----+----+--------------------+
   |         |                    |
 c1 = m^3    c2 = m^3             c3 = m^3
  mod n1      mod n2               mod n3
 (1023 bits) (1023 bits)          (1024 bits)

 three leftovers, each wrapped a different number of times

   CRT says: there is exactly ONE number under n1*n2*n3
   that equals c1 mod n1, c2 mod n2 and c3 mod n3.
   m^3 is such a number. And m^3 (2925 bits) is already
   under n1*n2*n3 (3069 bits), so it wrapped zero times there.
   m^3 is the answer. Take its cube root.
```

Two ciphertexts are not enough: the glue is then about 2046 bits, m^3 is wider
than that, and the root of the glue is junk. Step 6 prints that.

## Steps

Each step is a heading in the solver's output. Run:

```
python3 solvers/s5c40.py
```

**[1] three recipients, all of them stuck on e = 3**

```
  ok   n1 coprime with e = 3 (p,q not 1 mod 3): True
  ok   d1 exists: e*d = 1 mod lambda: 1
  primes skipped for landing on 1 mod 3: 1204
```

A prime p with `p mod 3 == 1` makes `gcd(3, p-1) == 3`, and then d does not
exist. The keygen skips those candidates, which is why it counted 1204
skips. A keygen that does not skip them just fails to make a key about a third
of the time. A 512-bit prime is 1023 or 1024 bits wide once multiplied, so the
product is 3069 to 3072 bits; the check accepts either.

**[2] one plaintext, no padding, three ciphertexts**

```
  m bits 975   m^3 bits 2925   one n about 1024 bits   two n about 2048
  ok   a ciphertext is not m^3, it is m^3 mod n: True
```

Read the two numbers: `m^3` is 2925 bits. One modulus is 1024 bits, so the
ciphertext is `m^3` with a chunk removed. Three moduli multiplied are 3069
bits, so `m^3` fits under them with 144 bits to spare. That spare room is the
whole attack.

**[3] the wrong move: root one ciphertext**

```
  ok   integer cube root of c1 recovers the message: False
  ok   c1 is not even a perfect cube: False
```

This is what everyone tries first, and it is the step that tells you the wrap
is real. `c1` is not a cube of anything, so there is nothing to root. You are
holding a number with a hole eaten out of it. Stop here unless you have more
ciphertexts.

**[4] CRT: glue the three leftovers into one integer**

```
  ok   x = c1 mod n1: True
  ok   x = c2 mod n2: True
  ok   x = c3 mod n3: True
```

The Chinese Remainder Theorem: if `x` must satisfy three congruences with
pairwise coprime moduli, there is exactly one such x under their product. The
solver builds it by summing `c_i * M_i * inv(M_i, mod m_i)`, written out rather
than imported, because the arithmetic is the exercise. The solver checks the
result by putting it back into all three congruences.

**[5] the exact cube root, and the message back**

```
  ok   x is a perfect cube: True
  ok   root == plaintext integer: True
  ok   byte-exact plaintext: True
```

`icbrt` is Newton's method on integers plus a correction loop. `float(x) ** (1/3)`
is not enough: a float carries 53 bits of precision and this number is 2925
bits, so it lands near the answer and never on it. The correction loop is what
turns "near" into exact.

Nobody used a private key. The keys were never touched. Three public leftovers
and one root that happens to be exact.

**[6] why exactly three, shown instead of argued**

```
  m^3 bits 2925   one n 1023   two n 2046
  ok   two ciphertexts still recover the message: False
  ok   three do: True
```

With two ciphertexts the glue is about 2046 bits and `m^3` is 2925, so the CRT
answer is `m^3` minus a multiple of `n1*n2`, and its cube root is not the
message. There is no exact root, only a root of something else. Three is the
first count where the box is wide enough.

**[7] how wide the hole is, measured, and what actually closes it**

```
  raw      m 975 bits  m^3 2925  M 3069  headroom 144 bits
  v1.5     block 128 bytes, 1010 bits as an integer  block^3 3028  headroom 41 bits
  ok   v1.5 padded: root recovers the block byte-exact: True
  widest   legal m 1023 bits  m^3 3068  fits: True
```

The folk line is "padding prevents the broadcast attack". Measured, that is
false at these sizes: PKCS#1 v1.5 makes the plaintext narrower (1010 bits as an
integer, because the block starts `00 02`), which eats 103 bits of the 144 bits
of headroom and closes nothing. Even the widest legal plaintext falls under
three equal-size moduli.

**[8] what actually closes it: a bigger e**

```
  ok   e = 65537: glued value is a perfect 65537th power: False
```

With e = 65537 you would need about 65537 ciphertexts to glue `m^65537` back
into one integer. That is the defence, and it is the one real-world RSA uses.

**[9] determinism**

```
  ok   second run's glued value is identical: True
  ok   second run's plaintext matches: True
```

Same seeds, same keys, same bytes. A break you cannot repeat is a story, not a
break.

## Reproduce this

```
[5] the exact cube root, and the message back
  ok   x is a perfect cube: True
  ok   root == plaintext integer: True
  ok   byte-exact plaintext: True
  plaintext  the ledger is under the third stair, the one that creaks. ...
  sha256     ef6dfeb085db1532
```

and the last line:

```
38 passed, 0 failed
```

## What this does not prove

- It does not break RSA with a sane exponent. e = 3 is the mistake here, not
  RSA.
- It says nothing about Coppersmith or Håstad beyond the counting argument. The
  version that survives padding or per-recipient messages needs a lattice, and
  that is not in this file.
- The keys are derived from seed strings so your run and mine match. A real
  keygen draws primes from the operating system's random source. Pinned primes
  would be a catastrophe in production; here they are what makes the case
  checkable.

## Exercise

Change one line: encrypt the same message to only two of the three recipients
and run step 4 and 5 on that. Before you run it, predict the number of bits in
the glue. Then check whether the root is exact. The answer is in step 6, but do
it yourself before you look.
