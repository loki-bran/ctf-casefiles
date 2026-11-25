# S6C45: a signer that takes its parameters from the other side

## What to do

About 25 minutes. A signing server lets a client propose the DSA domain
parameters `p`, `q` and `g`.

- Keep the honest `p` and `q`. Take the client's `g`.
- Swap `g` three ways: `0`, `p`, and `p + 1`.
- For each one: sign something, verify it, then verify something else that nobody signed.
- Step 4 is the one that matters: with `g = p + 1`, one pair `(r, s)` verifies against *any message*, without the private key and without signing anything.
- Step 7 is the defence, run, and it is the wrong move here. The shortcut check `g^q mod p == 1` misses one of the three; trust it and you believe it for six steps, then watch it fail on the seventh.
- Run one command per step, or `python3 solvers/s6c45.py` once for the same lines in one go.
- Python 3.8 or newer, standard library only. Nothing to install, no build, no data files.
- Run every command from the repo root.

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are the machine's output.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

Hold this in your head: `g` decides what the verifier can ever see. And `q` is
prime, so `g^q mod p == 1` leaves only two possible orders, `1` and `q`; that
fact is what makes the last step's arithmetic short, and it is checked there.

## What you have

- `solvers/s6c45.py`: builds the three bad generators, signs and verifies under
  each, constructs the magic signature, and then runs the parameter checks. Every
  number it claims, it prints. This is what you run.
- `casefiles/cryptopals_s6c45_dsa_parameter_tampering.md`: this file. This is
  what you compare the run against.
- Python 3 and a terminal. If "terminal" is the word that stopped you,
  `GLOSSARY.md`, entry **Terminal**.
- `GLOSSARY.md`, entries **DSA**, **Generator (g), order, and a group**,
  **Modular inverse**, **Nonce (in signing)**. This is where to go if one of those
  words is the thing that stopped you.
- Nothing under `data/`. This case generates every number it uses, so there is
  no artifact to fetch and nothing to type in.

## In plain words

DSA signs with two numbers, `r` and `s`. `r` is built from `g` and a random nonce
`k`. Verification rebuilds a value `v` out of `g`, the public key `y`, and the
message hash, and asks whether `v == r`. Normally the message is baked into `v`,
so a signature only matches the message it was made for.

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

### 1. Baseline: honest g, two messages, each signature tied to its own
```
$ python3 solvers/s6c45.py | sed -n '/^\[1\]/,/^\[2\]/{/^\[2\]/!p}'
[1] baseline: honest g, two messages signed and checked
  ok   honest signature on 'Hello, world' verifies: True
  ok   honest signature on 'Goodbye, world' verifies: True
  ok   and the Hello signature does not verify on Goodbye: True
```
Everything after this step is measured against these three lines. Whatever goes
wrong later goes wrong because `g` changed, not because the signing code was
broken all along.

### 2. g = 0: r is always zero, and every r = 0 passes an unguarded verifier
```
$ python3 solvers/s6c45.py | sed -n '/^\[2\]/,/^\[3\]/{/^\[3\]/!p}'
[2] g = 0: every signature is r = 0, and any r = 0 passes an unguarded verifier
  ok   signing under g = 0 produces r = 0: True
  ok   the signer's own signature verifies against the naked verifier: True
  ok   a made-up r = 0 signature verifies on 'Hello, world': True
  ok   and the same made-up signature verifies on 'Goodbye, world': True
  ok   a different made-up s also verifies: True
  ok   the r and s range guard rejects the signer's own signature: True
  ok   and every made-up one as well: True
  ok   honest g still passes the guarded verifier: True
  r = 0 for every nonce: True and True
```
"The naked verifier" means verification with no check that `0 < r < q` and
`0 < s < q`. Against that version, `r = 0` makes `u2 = 0`, `y` gets raised to the
zeroeth power and contributes `1`, and `g^u1` is `0`, so `v = 0 = r`. Any `s` you
type works. Any message works.

Now read the last three lines together. With the range guard in place, the
signer *cannot produce a single signature that verifies*, because every
signature it makes has `r = 0` and gets rejected. And honest `g` still passes. So
`g = 0` is a forgery against a sloppy verifier and a total outage against a
careful one. Both are failures; they are not the same failure.

### 3. g = p: the same failure, disguised as a big number
```
$ python3 solvers/s6c45.py | sed -n '/^\[3\]/,/^\[4\]/{/^\[4\]/!p}'
[3] g = p: the same failure, disguised as a big number
  ok   g = p is 0 mod p: True
  ok   signing under g = p also produces r = 0: True
  ok   a made-up r = 0 signature verifies under the naked verifier: True
  ok   and the guard rejects it, same as g = 0: True
  p mod p = 0
```
The last line is the whole difference: `p mod p` is `0`, so this is `g = 0` in a
costume, and the exponentiation never reduces `g` itself, so zero stays zero.
Whether it is a hole depends on how tightly the verifier bounds `g`: a bound of
`g < p + 1` passes it, and so does a check that only enforces `g > 0`, which is
the same pair that lets `g = 0` through. Step 7 prints the bound that catches
both.

### 4. g = p + 1: the message leaves the equation
```
$ python3 solvers/s6c45.py | sed -n '/^\[4\]/,/^\[5\]/{/^\[5\]/!p}'
[4] g = p + 1: the message leaves the equation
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
This is the one that survives the range guard. `r` and `s` are both in range, the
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
`u2 = z`. And `g^u1` is `1`, because `g` is `1` mod `p`. So the expression is
`y^z mod p mod q`, which is exactly the `r` you built. The hash `H(m)` only
appears inside `u1`, and `u1` is the exponent of `1`.

The `v` line is the verifier's own arithmetic printed beside `r`, so you do not
have to take the `v == r` step on my word.

### 5. The control: the same signature, honest g
```
$ python3 solvers/s6c45.py | sed -n '/^\[5\]/,/^\[6\]/{/^\[6\]/!p}'
[5] the control: same signature, honest g
  ok   the magic signature fails under the honest generator: True
```
Reuse `(r, s)` with the real `g` and it fails. This is the line that keeps the
case honest: `g = p + 1` is not a break of DSA, it is a break of a system that
lets a client choose `g`. `(p+1)^u mod p` is `1` only because `p+1` is `1` mod
`p`. Against the actual generator, neither half of the trick holds.

### 6. Determinism
```
$ python3 solvers/s6c45.py | sed -n '/^\[6\]/,/^\[7\]/{/^\[7\]/!p}'
[6] determinism
  ok   second construction gives the same integers: True
  magic sha256 d01a045805c1e848
```
No randomness in any of it. Same `z`, same `(r, s)`, same hash, every run.

### 7. The wrong defence: `g^q mod p == 1` on its own
```
$ python3 solvers/s6c45.py | sed -n '/^\[7\]/,/^$/{/^$/!p}'
[7] the wrong defence: g^q mod p == 1 on its own, and the check that misses
  ok   q is prime under ten Miller-Rabin bases: True
  g = 0      g^q mod p 0            range n  exp n  order none
  g = p      g^q mod p 0            range n  exp n  order none
  g = p + 1  g^q mod p 1            range n  exp y  order 1
  honest g   g^q mod p 1            range y  exp y  order q
  ok   range check 2 <= g <= p-2 rejects g = 0, g = p and g = p + 1: True
  ok   the exponent test g^q mod p == 1 rejects g = 0 and g = p: True
  ok   the exponent test alone lets g = p + 1 through: True
  ok   the order test (order == q) rejects all three bad g: True
  ok   the honest g passes every check: True
```
This is the step the old page asserted in prose and never ran. Real
implementations do validate domain parameters before a signature is ever made,
but there are two different checks that people call "validate `g`", and they do
not catch the same generators.

The four printed rows are the four candidates against three tests. The exponent
test is the shortcut: `g^q mod p == 1`. On `g = 0` and `g = p` it answers `0`,
so it rejects them. On `g = p + 1` it answers `1`, because `p + 1` is `1` mod `p`
and `1` to any power is `1`. So a port that implements the shortcut alone lets
the interesting generator through, and the guard on `r` and `s` in step 4 does
not help, because the magic signature passes it.

The check that catches all three is the range check `2 <= g <= p - 2` (all three
bad values are outside it), and the order test does too: `q` is prime, so
`g^q == 1` leaves order `1` or order `q`, and order `1` is exactly `g == 1` mod
`p`, which is `g = p + 1`. The range-check and order-test `ok` lines are that
arithmetic done by the machine.

The `order` column prints the order itself, not a flag that stands for one:
`none` for a `g` of `0` mod `p`, `1` for `g = p + 1`, `q` for the honest one. The
check beside it is `order == q`. An earlier version of this line printed
`order y/n`, the value of `g^q == 1 and g % p != 1`, and a reader flagged it:
a column named an order that was never computed, so a port written from this
page would have to guess what to compare. Computing the order costs one
exponentiation per row, which the run already pays.

### 8. Two runs, byte for byte
```
$ python3 solvers/s6c45.py > a.txt && python3 solvers/s6c45.py > b.txt && diff a.txt b.txt && echo identical && tail -1 b.txt && rm a.txt b.txt
identical
31 passed, 0 failed
```
No clock, no randomness, no file: the second run is the same bytes as the first.
This is the check that would go red the day the solver starts depending on
something it does not say it depends on.

## What this does not prove

- It does not break DSA. Step 5 is the live control: the same signature under
  the real `g` fails, and step 1 shows the honest parameters behaving.
- It does not say a real deployment is exposed. Step 7 prints what the
  validation actually catches and what the common shortcut misses. A
  deployment that does the range check, or the order test with the `g == 1`
  comparison, rejects all three before a signature is ever made. The lesson is
  about which side of the wire is trusted, and about a check that looks like a
  defence until you run it on the third generator.
- `g = 0` and `g = p` only become forgeries against a verifier with no range
  check on `r` and `s`. With the check, they are a denial of signing instead.
  Both measurements are printed; neither is the whole story alone.
- The magic signature needs a `z` where `r != 0`. On this modulus that is true
  for essentially every `z`; a solver that assumes it without testing is
  guessing, so step 4 checks it.
- Step 7's primality line is ten Miller-Rabin bases. That is a strong answer,
  not a proof; a composite that survives ten of those bases is not in this file's
  threat model, but the line does not say "prime", it says "prime under these
  bases".

## Reader log

2026-11-19, conversion. No outside read yet. The page changed in three ways
beyond formatting. The printed narration is gone: the solver used to print
sentences like "with a real g, a signature is tied to the message it was made
for", which reads like machine output and is my prose in a costume, so those
moved into the paragraphs between the boxes. `## Reproduce this` was removed;
each step now prints its own lines. And the old "what this does not prove"
said domain-parameter validation "kills all three of these before a signature is
ever made", which no run supported: step 7 now runs the two checks that sentence
was standing in for, and one of them, the exponent shortcut, does not kill
`g = p + 1`.

If you got stuck, send me the line you read twice, not a summary. The question I
want back from a cold reader: step 7 is the only step whose result surprised me,
so did you believe the range-check reasoning, or did you take the four printed
rows on trust until the `ok` lines agreed?