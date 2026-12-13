# S5C40: three ciphertexts, and one number nobody wrapped

## What to do

About thirty minutes. One message, three recipients, one shared exponent.

- You hold three ciphertexts and three public keys.
- Recover the message byte for byte, without any private key.
- The combined number is small enough that an exact integer root finishes it.
- Python 3 only. No packages, no build step.
- Run every command from the repo root.

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are the machine's output.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

## What you have

- `solvers/s5c40.py`: three keys derived from pinned seeds, one 122-byte
  message, the glue written out by hand, the integer root written out by hand.
  This is what you run, and every number it claims it prints.
- `casefiles/cryptopals_s5c40_rsa_broadcast.md`: this file. This is what you
  compare the run against.
- `GLOSSARY.md`, entries **Terminal**, **RSA**, **Modulus**, **Integer root**.
  This is where to go if one of those words is the thing that stopped you.

## In plain words

RSA encryption is `c = m^e mod n`. `mod n` means keep subtracting n until the
number fits under n. Nothing is lost, but the number wraps, and undoing the
wrap is what the private key does.

Three different moduli, same exponent e = 3:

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

### 1. Three recipients, all of them stuck on e = 3

```
$ python3 solvers/s5c40.py | sed -n '/^\[1\]/,/^\[2\]/{/^\[2\]/!p}'
[1] three recipients, all of them stuck on e = 3
  ok   n1 is 1024 or 1023 bits: True
  ok   n1 coprime with e = 3 (p,q not 1 mod 3): True
  ok   d1 exists: e*d = 1 mod lambda: 1
  ok   n2 is 1024 or 1023 bits: True
  ok   n2 coprime with e = 3 (p,q not 1 mod 3): True
  ok   d2 exists: e*d = 1 mod lambda: 1
  ok   n3 is 1024 or 1023 bits: True
  ok   n3 coprime with e = 3 (p,q not 1 mod 3): True
  ok   d3 exists: e*d = 1 mod lambda: 1
  primes skipped for landing on 1 mod 3: 1204
  ^ a keygen that does not skip those just fails to build a key.
  ok   all three moduli distinct: 3
  ok   product of the three is 3069-3072 bits: True
  product bits 3069  (512-bit primes make 1023- or 1024-bit moduli)
```

A prime p with `p mod 3 == 1` makes `gcd(3, p-1) == 3`, and then d does not
exist. The keygen skips those candidates, which is the 1204 the run counts. A
keygen that does not skip them just fails to build a key about a third of the
time, and nothing anywhere says why.

Read the width lines next: a 512-bit prime makes a 1023- or 1024-bit modulus,
so three of them multiply to 3069 to 3072 bits. This run built 3069. The check
accepts the whole range, so it cannot pass on one lucky width.

### 2. One plaintext, no padding, three ciphertexts

```
$ python3 solvers/s5c40.py | sed -n '/^\[2\]/,/^\[3\]/{/^\[3\]/!p}'
[2] one plaintext, no padding, three ciphertexts
  ok   message is 122 bytes: 122
  ok   message < every modulus: True
  m bits 975   m^3 bits 2925   one n about 1024 bits   two n about 2048
  m^3 fits under three moduli (3072 bits): True
  ok   three ciphertexts, all different: 3
  ok   a ciphertext is not m^3, it is m^3 mod n: True
  That difference is the whole obstacle. The recipient can undo it;
  an attacker cannot, because undoing it needs d.
```

Two numbers do the work here. `m` is 975 bits, `m^3` is 2925, one modulus
is about 1024. So a single ciphertext is `m^3` with a chunk bitten out of it.

Three moduli multiply to 3069 bits and `m^3` is 2925, which leaves 144 bits of
room. The line about three moduli prints the top of the accepted range, 3072;
the product this run built is the 3069 from step 1. That spare room is the
whole attack.

### 3. The wrong move: root one ciphertext

```
$ python3 solvers/s5c40.py | sed -n '/^\[3\]/,/^\[4\]/{/^\[4\]/!p}'
[3] the wrong move: root one ciphertext
  ok   integer cube root of c1 recovers the message: False
  ok   c1 is not even a perfect cube: False
  Nothing to take a root of. c1 wrapped once, and the wrap is the secret.
  Same with two ciphertexts, which is step 6. This is the dead end.
```

This is the step that tells you the wrap is real. `c1` is not the cube of
anything, so there is nothing to take a root of. You are holding a number with
a hole eaten out of it.

Stop here unless you have more ciphertexts. Two are still not enough, and step
6 prints that.

### 4. Glue the three leftovers into one integer

```
$ python3 solvers/s5c40.py | sed -n '/^\[4\]/,/^\[5\]/{/^\[5\]/!p}'
[4] CRT: glue the three leftovers into one integer
  ok   M = n1*n2*n3: True
  ok   x = c1 mod n1: True
  ok   x = c2 mod n2: True
  ok   x = c3 mod n3: True
  x is 2925 bits, still not m^3 unless m^3 < M
```

If `x` must satisfy three congruences with pairwise coprime moduli, there is
exactly one such x under their product. The solver builds it by summing
`c_i * M_i * inv(M_i, m_i)`, written out rather than imported, because the
arithmetic is the exercise. Then it puts the result back into all three
congruences instead of trusting itself.

`x` comes out 2925 bits. That is the same width as `m^3`, which is the hint.

### 5. The exact cube root, and the message back

```
$ python3 solvers/s5c40.py | sed -n '/^\[5\]/,/^\[6\]/{/^\[6\]/!p}'
[5] the exact cube root, and the message back
  ok   x is a perfect cube: True
  ok   root == plaintext integer: True
  ok   byte-exact plaintext: True
  plaintext  the ledger is under the third stair, the one that creaks. ...
  sha256     ef6dfeb085db1532
  Nobody used d. The keys were never touched. Three public leftovers
  and one root that happens to be exact.
```

`icbrt` is Newton's method on integers plus a correction loop. `float(x) **
(1/3)` is not enough: a float carries 53 bits and this number is 2925, so it
lands near the answer and never on it. The correction loop turns near into
exact, and the run proves it by comparing the recovered bytes with the bytes it
encrypted.

Nobody used a private key. The keys were never touched.

### 6. Why exactly three, shown instead of argued

```
$ python3 solvers/s5c40.py | sed -n '/^\[6\]/,/^\[7\]/{/^\[7\]/!p}'
[6] why exactly three, shown instead of argued
  m^3 bits 2925   one n 1023   two n 2046
  ok   one ciphertext is a perfect cube: False
  ok   two ciphertexts are a perfect cube: False
  ok   two ciphertexts still recover the message: False
  ok   three do: True
  With two moduli the glue is about 2046 bits and m^3 is wider than that,
  so the CRT answer is m^3 minus a multiple of M, and its root is junk.
  Three is not magic: it is the first count where 122 bytes * 3 boxes fit
```

With two moduli the glue is about 2046 bits and `m^3` is 2925, so the CRT
answer is `m^3` minus a multiple of `n1*n2` and its root is junk. The run
produces that junk and tests it rather than asserting it.

Three is not a magic number. It is the first count where 122 bytes times three
boxes fits around the number.

### 7. How wide the hole is, measured, and what does not close it

```
$ python3 solvers/s5c40.py | sed -n '/^\[7\]/,/^\[8\]/{/^\[8\]/!p}'
[7] how wide the hole is, measured -- and what actually closes it
  ok   raw message: m^3 fits under M: True
  raw      m 975 bits  m^3 2925  M 3069  headroom 144 bits
  v1.5     block 128 bytes, 1010 bits as an integer  block^3 3028  headroom 41 bits
  ok   v1.5 padded: block^3 still fits under M: True
  ok   v1.5 padded: glued value is a perfect cube: True
  ok   v1.5 padded: root recovers the block byte-exact: True
  So at 1024-bit keys with e = 3, PKCS#1 v1.5 padding does not stop
  this attack. The leading 0x00 byte costs 8 of the 100-odd bits of
  headroom and buys nothing. That is measured above, not argued.
  widest   legal m 1023 bits  m^3 3068  fits: True
  ok   even a maximal legal plaintext fits under three equal-size moduli: True
  ^ that is the real shape of it: with three moduli of the same width,
  every legal plaintext falls. Padding was never the wall.
```

The folk line is "padding prevents the broadcast attack". Here it is
measured instead of repeated. PKCS#1 v1.5 makes the block 128 bytes, which is
1010 bits as an integer because it starts with `00 02`. Cube that: 3028, still
under 3069. The run re-encrypts the padded block, glues it, roots it, and gets
the block back byte-exact.

Then the widest legal plaintext: 1023 bits, `m^3` 3068, still fits. With three
moduli of the same width there is no legal plaintext that escapes, so padding
was never the wall.

### 8. What actually closes it

```
$ python3 solvers/s5c40.py | sed -n '/^\[8\]/,/^\[9\]/{/^\[9\]/!p}'
[8] what actually closes it: a bigger e
  ok   e = 65537: glued value is a perfect 65537th power: False
  ok   e = 65537: root recovers the message: False
  To glue m^65537 back into one integer you would need about 65537
  keys, not three. That is the defence: raise e, or pad with OAEP and
  a full-width block. e = 3 is the mistake, and it is still shipped.
```

Raise the exponent. To glue `m^65537` back into one integer you would need
about 65537 ciphertexts, not three. That is why real RSA ships e = 65537 and
pads with OAEP on a full-width block.

e = 3 is the mistake here, not RSA.

### 9. Determinism

```
$ python3 solvers/s5c40.py | sed -n '/^\[9\]/,$p'
[9] determinism
  ok   second keygen gives the same three moduli: True
  ok   second run's glued value is identical: True
  ok   second run's plaintext matches: True
  Same seeds, same keys, same bytes. A break you cannot repeat is a
  story, not a break.

38 passed, 0 failed
```

Same seeds, same keys, same bytes. A break you cannot repeat is a story,
not a break. The last line is the solver's own tally.

## What this does not prove

- It does not break RSA with a sane exponent. e = 3 is the mistake here, not
  RSA.
- It says nothing about the versions that survive padding or per-recipient
  messages beyond the counting argument. Those need a lattice, and that is not
  in this file.
- The keys are derived from seed strings so your run and mine match. A real
  keygen draws primes from the operating system's random source. Pinned primes
  would be a catastrophe in production; here they are what makes the case
  checkable.

## Exercise

Encrypt the same message to only two of the three recipients and run the glue
and the root on that. Before you run it, predict the number of bits in the
glue. Then check whether the root is exact. Step 6 already prints the answer,
so do it yourself before you look.

## Reader log

**No outside read yet, as of 2026-11-14.** Converted and run by the control on
that date: nine blocks, all nine printing what the file shows. That is evidence
the page is followable, not evidence anyone followed it. If you get stuck, the
line you got stuck on is worth more to me than a compliment: it is the only
thing that tells me where this file fails.
