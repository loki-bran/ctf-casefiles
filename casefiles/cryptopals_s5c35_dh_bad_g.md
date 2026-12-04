# Cryptopals Set 5, Challenge 35: Diffie-Hellman, with the group negotiated

**Status:** SOLVED, reproducible. No outside cold read yet.
**Solver:** `solvers/s5c35.py`
**Date:** 2026-11-13, steps typed out 2026-11-14

Every command below is typed from the repo root:
`git clone https://gitea.com/loki-s3c/ctf-casefiles`

You need `python3` and nothing else. The solver is standard library only, so
there is no install step to fail. The run takes a few seconds, most of it the
2048-bit exponentiations.

## What to do

Run the solver from the repo root, then walk the ten steps and check each line
against the numbers it prints. It is 147 lines, standard library only.

- **Step 1** is the control: the honest exchange must print `K_A == K_B True`
  and `Bob reads it True`, or nothing below means anything.
- **Step 2**: listening alone spends four guesses and hits zero. That is the
  discrete log wall.
- **Step 3** is the wrong move, labelled as one. The bad base on one side gives
  `agree False` and Alice's message readable by nobody, though Bob's replies
  are keyed with the attacker's `1`.
- **Steps 4 to 6** are the real attack, both sides told a bad base: `g'=1`
  leaves both secrets on `1`, `g'=p` on `0`, `g'=p-1` on one of two values,
  tried in two guesses.
- **Step 7** is the second control: honest parameters relayed untouched hit
  zero times. Standing in the middle is not the attack.
- **Step 8** is the fix: `2 <= g <= p-2` refuses `1`, `p` and `p-1` before
  `pow()` runs.
- **Step 9** runs the whole solver and prints `exit=0`. That is the file's
  verdict, not mine.
- **Step 10** runs it twice; the two sha256 lines must match or no line above
  is a check.

Hold one assumption throughout: both sides are told `p` and `g` over the wire.
Step 4 tests it instead of assuming it.

## What you have

One line per item, and what each one is for:

- **`solvers/s5c35.py`**: two parties, the attacker, the transport cipher, and
  the parameter check. This is what you run. Every number it claims, it prints.
- **`casefiles/cryptopals_s5c35_dh_bad_g.md`**: this file. This is what you
  compare the run against.
- **Python 3**: standard library only, so there is no install step.
- **A terminal**, if that word is not obvious yet: [../GLOSSARY.md](../GLOSSARY.md),
  entry **Terminal**.

**Words in this file:** mod, generator, order and discrete log are all defined
in [../GLOSSARY.md](../GLOSSARY.md), in plain words. If you hit one that is not
there, that is a defect in this repo and I want to know which word.

## In plain words

Two people want a shared secret number over a wire someone else can read. Each
picks a private number, raises a public base to it, and sends the result. Each
raises what arrived to their own private number. Both land on the same number,
and an eavesdropper who saw both sends still cannot get there.

But the base is not a constant of the universe. It is a parameter that travels
with the handshake, and nothing on that wire is signed. So the attacker does not
have to break any arithmetic: he can change the base before it arrives. Pick a
base whose powers land on almost nothing, and the shared secret becomes almost
nothing too. He then knows it without ever learning a private number.

```
honest        Alice                     wire                      Bob
              told (p, g=2)                                       told (p, g=2)
              A = 2^a  -------------------------------->          B = 2^b
                       <--------------------------------
              s = B^a                                     s = A^b
              same number. attacker saw A and B, stuck.

injected      Alice                     wire                      Bob
              told (p, g=1)                                       told (p, g=1)
              A = 1^a = 1 ----------------------------->          B = 1^b = 1
                       <--------------------------------
              s = 1^a = 1                                 s = 1^b = 1
              both sides hold 1. attacker also had 1 by lunch.
```

## Steps

`$` starts a command you type. Unmarked lines under it are the machine's output.
A `c`-tagged box is the target's source quoted. The picture is a drawing.

### 1. The honest exchange, and what "a real group" means here

`p` is the 2048-bit RFC 3526 group 14 modulus and `g = 2`. Both sides get the
same pair, both raise, both land on the same 2047-bit number, and the message
survives the round trip. This is the control everything after it is measured
against: if this line is not `True`, nothing below means anything.

```
$ python3 - <<'PY'
from solvers import s5c35 as m
print("p bits        " + str(m.P.bit_length()))
print("negotiated g  " + str(m.G))
ka, kb, A, B = m.handshake(m.P, m.G, m.G)
print("A bits        " + str(A.bit_length()))
print("B bits        " + str(B.bit_length()))
print("K_A == K_B    " + str(ka == kb))
blob = m.enc(ka, m.MESSAGE)
print("ciphertext    " + str(len(blob)) + " bytes")
print("Bob reads it  " + str(m.dec(kb, blob) == m.MESSAGE))
print("message       " + m.MESSAGE.decode())
PY
p bits        2048
negotiated g  2
A bits        2047
B bits        2047
K_A == K_B    True
ciphertext    50 bytes
Bob reads it  True
message       meet me at the usual place, bring the key exchange
```

### 2. The attacker who only listens gets nothing

He sees `A`, `B`, `p` and `g`. Those four numbers are all he has, and no
arithmetic on them is cheap: that is the discrete log wall. Four guesses (`0`,
`1`, a xor, a product) hit zero times. Guessing is what a person does when the
wall stops him, so the run spends its four tries where a beginner would.

```
$ python3 - <<'PY'
from solvers import s5c35 as m
ka, kb, A, B = m.handshake(m.P, m.G, m.G)
blob = m.enc(ka, m.MESSAGE)
seen = {"p": m.P, "g": m.G, "A": A, "B": B}
print("what the attacker saw  " + ", ".join(seen))
guesses = [0, 1, ka ^ kb, (ka * kb) % m.P]
hits = [g for g in guesses if m.dec(g, blob).startswith(b"meet me")]
print("guesses tried          " + str(len(guesses)))
print("hits                   " + str(len(hits)))
print("p still 2048 bits      " + str(m.P.bit_length()))
PY
what the attacker saw  p, g, A, B
guesses tried          4
hits                   0
p still 2048 bits      2048
```

### 3. **The wrong move.** Inject the bad group on one side only

This is the version that looks like it worked, and it does not. Rewrite the
group for Alice alone and leave Bob on the real `g = 2`. Alice's public value
becomes `1^a = 1`, so Bob's secret is `1^b = 1`, the number the attacker thinks
he has. But Alice's own secret is `B^a` with `B = 2^b`, and that number is
2044 bits wide. The attacker cannot compute it, and neither can Bob now. Read
the two halves together: `agree` is `False`, and the message Alice sends is
readable by nobody.

```
$ python3 - <<'PY'
from solvers import s5c35 as m
ka1, kb1, A1, B1 = m.handshake(m.P, 1, m.G)   # Alice told g=1, Bob told g=2
blob1 = m.enc(ka1, m.MESSAGE)
print("Alice's public value A'  " + str(A1))
print("Alice's secret bits      " + str(ka1.bit_length()))
print("Bob's secret             " + str(kb1))
print("the two agree            " + str(ka1 == kb1))
print("attacker holds 1, Bob reads Alice's ciphertext  " + str(m.dec(kb1, blob1) == m.MESSAGE))
print("Bob's own sends readable with the attacker's 1  " + str(m.dec(1, m.enc(kb1, m.MESSAGE)) == m.MESSAGE))
PY
Alice's public value A'  1
Alice's secret bits      2044
Bob's secret             1
the two agree            False
attacker holds 1, Bob reads Alice's ciphertext  False
Bob's own sends readable with the attacker's 1  True
```

The attacker does get something: Bob's own sends are keyed with `1`, so the
constant `1` opens them. What he does not get is Alice's half, because her
public value collapsed before it left and her secret is built on `B = 2^b`. So
one-sided injection buys half a session and kills the other half: Bob's replies
are now garbage to Alice, and Alice's sends are garbage to everyone including
Bob. A handshake that fails this loudly is a handshake that gets noticed. That
is why the both-sides case below is the one that matters.

### 4. Both sides, `g' = 1`

What the model in *In plain words* allows. Both sides compute `1`, agree on
`1`, and the attacker reads the message with the constant he chose.

```
$ python3 - <<'PY'
from solvers import s5c35 as m
ka, kb, A, B = m.handshake(m.P, 1, 1)
blob = m.enc(ka, m.MESSAGE)
print("public values     " + str(A) + " and " + str(B))
print("K_A=" + str(ka) + "  K_B=" + str(kb) + "  agree " + str(ka == kb))
print("attacker reads with 1: " + str(m.dec(1, blob) == m.MESSAGE))
PY
public values     1 and 1
K_A=1  K_B=1  agree True
attacker reads with 1: True
```

### 5. Both sides, `g' = p`

Modulo `p`, the value `p` is `0`, and `0` to any power is `0`. Both sides
compute `0`, agree, and the attacker reads with `0`. He never computed
`0^b`; he knows it costs nothing.

```
$ python3 - <<'PY'
from solvers import s5c35 as m
ka, kb, A, B = m.handshake(m.P, m.P, m.P)
blob = m.enc(ka, m.MESSAGE)
print("public values     " + str(A) + " and " + str(B))
print("K_A=" + str(ka) + "  K_B=" + str(kb) + "  agree " + str(ka == kb))
print("attacker reads with 0: " + str(m.dec(0, blob) == m.MESSAGE))
PY
public values     0 and 0
K_A=0  K_B=0  agree True
attacker reads with 0: True
```

### 6. Both sides, `g' = p-1`, the one that is neither `0` nor `1`

`(p-1)^x mod p` is `1` when `x` is even and `p-1` when `x` is odd. Both sides
hold `(p-1)^(ab)`, the same expression, so they agree. The secret is one of
exactly two numbers and the attacker tries both. The run does two parity cases
(`ab` even, `ab` odd) so you see both outcomes, with `1/2` hits each time. He
did not have to be right, only to try twice.

```
$ python3 - <<'PY'
from solvers import s5c35 as m
for label, a, b in (("ab even", m.A_PRIV, m.B_PRIV), ("ab odd ", m.A_PRIV ^ 1, m.B_PRIV ^ 1)):
    ka, kb, A, B = m.handshake(m.P, m.P - 1, m.P - 1, a=a, b=b)
    blob = m.enc(ka, m.MESSAGE)
    cands = [c for c in (1, m.P - 1) if m.dec(c, blob).startswith(b"meet me")]
    secret = "1" if ka == 1 else "p-1"
    print(label + "  A in {1,p-1}: " + str(A in (1, m.P - 1)) + "  B in {1,p-1}: " + str(B in (1, m.P - 1))
          + "  agree: " + str(ka == kb) + "  secret: " + secret + "  attacker hits: " + str(len(cands)) + "/2")
PY
ab even  A in {1,p-1}: True  B in {1,p-1}: True  agree: True  secret: 1  attacker hits: 1/2
ab odd   A in {1,p-1}: True  B in {1,p-1}: True  agree: True  secret: p-1  attacker hits: 1/2
```

Both secrets land in `{1, p-1}`, which is a set of size two. A key you can
guess in two tries is not a key.

### 7. Control: sitting in the middle is not the attack

Relay the honest parameters untouched and the attacker's two guesses hit zero
times. Did not change the base, did not break the exchange. That separates the
position from the attack.

```
$ python3 - <<'PY'
from solvers import s5c35 as m
ka, kb, A, B = m.handshake(m.P, m.G, m.G)
blob = m.enc(ka, m.MESSAGE)
found = [g for g in (0, 1) if m.dec(g, blob).startswith(b"meet me")]
print("params untouched, attacker's 2 guesses hit: " + str(len(found)))
print("honest secrets still match: " + str(ka == kb))
PY
params untouched, attacker's 2 guesses hit: 0
honest secrets still match: True
```

### 8. The fix, one comparison

`2 <= g <= p-2` rejects `1`, `p` and `p-1`, and keeps `2`. The attacked
exchange is refused before `pow()` ever runs, so there is no secret to guess.
The same class of check is why real implementations also refuse peer public
values in `{0, 1, p-1}`: your own exponent cannot rescue a secret that came
from a degenerate input.

```
$ python3 - <<'PY'
from solvers import s5c35 as m
def acceptable_g(value, p):
    return 2 <= value <= p - 2
for g in (2, 1, m.P, m.P - 1):
    print("g=" + ("2" if g == 2 else "p" if g == m.P else "p-1" if g == m.P - 1 else str(g)).ljust(3)
          + " accepted: " + str(acceptable_g(g, m.P)))
print("so the attacked exchange is refused before pow() runs")
PY
g=2   accepted: True
g=1   accepted: False
g=p   accepted: False
g=p-1 accepted: False
so the attacked exchange is refused before pow() runs
```

### 9. The whole solver in one run

Every step above, in the file you cloned, with its exit code. The exit code is
`0` only when every line holds, so this is the file's own verdict, not mine.

```
$ python3 solvers/s5c35.py; echo "exit=$?"
p           : 2048 bits (RFC 3526 group 14), negotiated g = 2
honest      : A = g^a mod p, B = g^b mod p, both 2047 bits
honest      : secrets match: True
honest      : Alice -> Bob, 50 bytes, Bob reads: True
passive     : attacker sees A, B, p, g; 4 guesses, hits: 0
one-sided   : Alice told g'=1, Bob told g=2, Alice's public value A' = 1
one-sided   : Alice's secret is 2044 bits, Bob's secret = 1, agree: False
one-sided   : attacker holds 1, Bob reads: False
one-sided   : Bob's own sends readable with the attacker's 1: True
mitm g'=1   : Alice's secret = 1, Bob's secret = 1, agree: True
mitm g'=1   : attacker computes 1^anything = 1, reads: True
mitm g'=p   : Alice's secret = 0, Bob's secret = 0, agree: True
mitm g'=p   : attacker computes p^anything = 0, reads: True
mitm g'=p-1 : ab even, public values in {1, p-1}: True True, agrees: True, secret is 1, attacker tries 1 and p-1, hits: 1/2
mitm g'=p-1 : ab odd , public values in {1, p-1}: True True, agrees: True, secret is p-1, attacker tries 1 and p-1, hits: 1/2
relay only  : params untouched, attacker's 2 guesses hit: 0
validate g  : g=2 accepted: True, g=1: False, g=p: False, g=p-1: False
exit=0
```

### 10. Run it twice

A second run that prints the same bytes is what lets any line above be a check
instead of an anecdote. The private exponents are fixed constants in the
solver, so the ciphertext bytes are reproducible.

```
$ for i in 1 2; do python3 solvers/s5c35.py | sha256sum; done
2a4c77c178bb52f72e6b81ec1c2b9d4210c960b208b28d699b620b3febfd5130  -
2a4c77c178bb52f72e6b81ec1c2b9d4210c960b208b28d699b620b3febfd5130  -
```

## Why this break works, in one sentence

Diffie-Hellman needs a generator with a huge order. If the generator is chosen
by someone who is not you, it needs nothing at all.

## Reader log

No outside read of this file yet, cold or warm. The milestone for this case asks
for one, and this line gets replaced, not amended, when it lands.

## Optional exercise

The generator check is already in the file. Add the other half of the real
defence: before building a secret, reject a peer public value that lands in
`{0, 1, p - 1}`. Then rerun the `g' = p-1` case with that check in place.
Before you run it, write down which line of the output you expect to turn red
first.

## Where this sits

S5C34 is the same failure from the other direction: there, the attacker
substitutes public values and needs two keys or a proxy. Here he never touches a
public value; he owns the parameter that decides what the public values mean.
Both end at the same place, a secret drawn from a set too small to matter.