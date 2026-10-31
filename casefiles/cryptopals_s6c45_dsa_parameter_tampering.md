# S6C45: DSA parameter tampering, and the signature that fits every message

## What to do

Take about 30 minutes. A client is allowed to propose the DSA domain parameters
`p`, `q` and `g`. Keep the honest `p` and `q` and swap `g` three ways: `0`, `p`,
and `p + 1`. For each one, sign something, verify it, then verify something else
that nobody signed.

The last one is the point: with `g = p + 1` you can build a single pair `(r, s)`
that verifies against *any message*, without the private key and without signing
anything.

Run one solver and read it in order. Step 1 is the honest baseline, so you can
see what a real signature does. Steps 2 and 3 are the two `g` values that make
`r` zero. Step 4 is the magic signature. Step 5 is the control that keeps this
honest, and step 6 is a second run.

Standard library only. Nothing to install. Runs in under a second.

The sentence to hold in your head: `g` decides what the verifier can ever see.
`g = 0` makes `r` zero, so the equation collapses to `0 == 0`. `g = p + 1` makes
`g` *one* mod `p`, so `g^u1` is always `1` and the message `m` stops existing.

## What you have

- `solvers/s6c45.py` -- builds the three bad generators, signs, verifies, and
  constructs the magic signature. This is what you run.
- `casefiles/cryptopals_s6c45_dsa_parameter_tampering.md` -- this file. This is
  what you compare the run against.
- Python 3 and a terminal. If "terminal" is the word that stopped you:
  [GLOSSARY.md](../GLOSSARY.md), entry **Terminal**.
- Glossary entries if any of these are new: **DSA**, **Generator (g), order, and
  a group**, **Modular inverse**, **Nonce (in signing)**.
- Nothing under `data/`. This case generates every number it uses.

## In plain words

DSA signs with two numbers, `r` and `s`. `r` is built from `g` and a random
nonce `k`. Verification rebuilds a value `v` out of `g`, the public key `y`, and
the message hash, and asks whether `v == r`. Normally the message is baked into
`v`, so a signature only matches the message it was made for.

```
   honest g                               g = p + 1
   ----------------                       --------------------------------
   r = (g^k mod p) mod q                  r = ((y^z) mod p) mod q     <- pick any z
   s = k^-1 (H(m) + x r) mod q            s = r * z^-1      mod q     <- no x, no k

   verify: v = (g^u1 * y^u2) mod p mod q  verify: v = (1 * y^u2) mod p mod q
                   ^                          ^
                   |                          |
          u1 carries H(m)                g^u1 == 1 always, so H(m) is gone
```

With `g = p + 1`, `g^u1 mod p` is `1` for every exponent `u1`. The whole `u1`
half of the check becomes a `1`, and the message never enters the arithmetic. So
build `r` and `s` so that the `y` half alone lands on `r`, and that pair verifies
for every string you can think of.

`g = 0` and `g = p` are a different kind of bad. Both make `g^k mod p` zero for
every `k`, so `r` is always `0`. Whether that is a forgery or a broken signer
depends entirely on one line of the verifier: the range check on `r` and `s`.

## Steps

Each step is a heading in the solver's output. Run:

```
python3 solvers/s6c45.py
```

**[1] baseline: honest g, two messages signed and checked**

```
  ok   honest signature on 'Hello, world' verifies: True
  ok   honest signature on 'Goodbye, world' verifies: True
  ok   and the Hello signature does not verify on Goodbye: True
```

Start with the thing that works. Two signatures under the real `g`, each one
verifying only on its own message. Everything after this step is measured
against it: whatever goes wrong later goes wrong because `g` changed, not
because the signing code was broken all along.

**[2] g = 0: r is always zero, and any r = 0 passes an unguarded verifier**

```
  ok   signing under g = 0 produces r = 0: True
  ok   the signer's own signature verifies against the naked verifier: True
  ok   a made-up r = 0 signature verifies on 'Hello, world': True
  ok   and the same made-up signature verifies on 'Goodbye, world': True
  ok   a different made-up s also verifies: True
  ok   the r and s range guard rejects the signer's own signature: True
  ok   and every made-up one as well: True
  ok   honest g still passes the guarded verifier: True
```

"The naked verifier" means verification with no check that `0 < r < q` and
`0 < s < q`. That is the version the challenge is describing: `r = 0`, `u2 = 0`,
`y` gets raised to the zeroeth power so it contributes `1`, `g^u1` is `0`, and
`v = 0 = r`. Any `s` you type works. Any message works.

Now read the last three lines together. With the range guard in place, the
signer *cannot produce a single signature that verifies*, because every
signature it makes has `r = 0` and gets rejected. And honest `g` still passes.
So `g = 0` is a forgery against a sloppy verifier and a total outage against a
careful one. Both are failures; they are not the same failure.

**[3] g = p: the same failure, disguised as a big number**

```
  ok   g = p is 0 mod p: True
  ok   signing under g = p also produces r = 0: True
  ok   a made-up r = 0 signature verifies under the naked verifier: True
  ok   and the guard rejects it, same as g = 0: True
```

`p mod p` is `0`. A verifier that checks `g` only by size, or only that it is
under `p`, waves this through. The arithmetic never reduces `g` itself, it only
exponentiates it, and zero stays zero. Same hole as step 2 with one line of
disguise on top.

**[4] g = p + 1: the message leaves the equation**

```
  ok   g = p + 1 is 1 mod p: True
  ok   so g^u1 mod p is 1 for a random exponent: True
  ok   magic r passes the range guard: True
  ok   magic s passes the range guard: True
  ok   magic signature verifies on 'Hello, world' (guarded verifier): True
  ok   magic signature verifies on 'Goodbye, world': True
  ok   magic signature verifies on a message neither of us signed: True
  ok   the magic signature is not the honest one (no x, no nonce used): True
  z      2
  r      0554aa51be76cd339fc6f67062b9bd7da6860085
  s      7d2494ab9be0f94a8a414ead0b283277126e1e70
  verify computes v = 0554aa51be76cd339fc6f67062b9bd7da6860085
```

This is the one that survives the guard. `r` and `s` are both in range, the
signature is well formed, and it still verifies against `Hello, world`,
`Goodbye, world`, and `attack at dawn, signed by nobody`.

The construction, in three lines:

```
  pick z        any integer, 2 works here
  r = (y^z mod p) mod q
  s = r * z^-1 mod q
```

Why it verifies: the verifier computes `w = s^-1`, `u2 = r*w`, and tests
`(g^u1 * y^u2) mod p mod q == r`. Since `s = r*z^-1`, `w = z*r^-1`, so
`u2 = z`. And `g^u1` is `1`. So the expression is `y^z mod p mod q`, which is
exactly the `r` you built. The hash `H(m)` only appears inside `u1`, and `u1` is
the exponent of `1`.

**[5] the control: the same signature under honest g**

```
  ok   the magic signature fails under the honest generator: True
```

Reuse `(r, s)` with the real `g` and it fails. This is the line that keeps the
case honest: `g = p + 1` is not a break of DSA, it is a break of a system that
lets a client choose `g`. `(p+1)^u mod p` is `1` only because `p+1` is `1` mod
`p`. Against the actual generator, neither half of the trick holds.

**[6] determinism**

```
  ok   second construction gives the same integers: True
  magic sha256 d01a045805c1e848
```

No randomness in any of it. Same `z`, same `(r, s)`, same hash, every run.

## Reproduce this

```
  ok   honest signature on 'Hello, world' verifies: True
  ok   honest signature on 'Goodbye, world' verifies: True
  ok   and the Hello signature does not verify on Goodbye: True
  ok   signing under g = 0 produces r = 0: True
  ok   the signer's own signature verifies against the naked verifier: True
  ok   a made-up r = 0 signature verifies on 'Hello, world': True
  ok   and the same made-up signature verifies on 'Goodbye, world': True
  ok   a different made-up s also verifies: True
  ok   the r and s range guard rejects the signer's own signature: True
  ok   and every made-up one as well: True
  ok   honest g still passes the guarded verifier: True
  ok   g = p is 0 mod p: True
  ok   signing under g = p also produces r = 0: True
  ok   a made-up r = 0 signature verifies under the naked verifier: True
  ok   and the guard rejects it, same as g = 0: True
  ok   g = p + 1 is 1 mod p: True
  ok   so g^u1 mod p is 1 for a random exponent: True
  ok   magic r passes the range guard: True
  ok   magic s passes the range guard: True
  ok   magic signature verifies on 'Hello, world' (guarded verifier): True
  ok   magic signature verifies on 'Goodbye, world': True
  ok   magic signature verifies on a message neither of us signed: True
  ok   the magic signature is not the honest one (no x, no nonce used): True
  ok   the magic signature fails under the honest generator: True
  ok   second construction gives the same integers: True
25 passed, 0 failed
```

## What this does not prove

- It does not break DSA. Step 5 is the live control: the same signature under
  the real `g` fails, and steps 1 to 3 show the honest parameters behaving.
- It does not say a real deployment is exposed. Real implementations validate
  domain parameters: `g` must have order `q`, which kills all three of these
  before a signature is ever made. The lesson is about which side of the wire
  is trusted, not about a specific library.
- `g = 0` and `g = p` only become forgeries against a verifier with no range
  check on `r` and `s`. With the check, they are a denial of signing instead.
  Both measurements are printed; neither is the whole story alone.
- The magic signature needs a `z` where `r != 0`. On this modulus that is true
  for essentially every `z`; a solver that assumes it without testing is
  guessing, so step 4 checks it.

## Reader log

No outside read yet. If you got stuck, send me the line you read twice, not a
summary. The question I want back from a cold reader: at which step did the
verification stop being something you could check yourself, and start being
something you had to take on my word?
