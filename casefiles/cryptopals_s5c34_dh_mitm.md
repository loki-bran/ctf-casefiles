# S5C34: two parties agree on a number, and neither shout is signed

## What to do

- Run one solver, then check seven claims in its output yourself instead of
  taking my word for them: the honest exchange agrees; watching the wire buys
  an attacker nothing; the obvious man-in-the-middle move costs two keys
  instead of one; handing over `1` collapses the secret; handing over `p`
  collapses it the same way; a relay that changes nothing gets nothing; the
  leftover value `p-1` falls to two tries.
- Job: end up holding the exact key both sides use, without ever learning
  either private exponent.
- `python3` and nothing else: standard library only, no network, no data files,
  no install step. Every command runs from the repo root.
- If you read one line of the run, read `mitm a'=1   : Mallory recovers the
  message exactly: True`, then step 3 for why sitting in the middle is not the
  break.
- Step 9 walks the same arithmetic on `p = 11`, so none of it has to be taken
  from the 2048-bit numbers.

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are machine output.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

## What you have

- `solvers/s5c34.py` -- two parties, the attacker, and the transport cipher in
  one file. This is what you run; it prints every number it claims.
- `casefiles/cryptopals_s5c34_dh_mitm.md` -- this file. This is what you compare
  the run against.
- `python3` -- standard library only. `hashlib` is the only import with a job
  beyond printing.
- A terminal, if that word is not obvious yet: [GLOSSARY.md](../GLOSSARY.md),
  entry **Terminal**.
- Words used below -- prime, modulo, exponent, order, ciphertext -- are in
  [../GLOSSARY.md](../GLOSSARY.md). A word missing from there is a defect in this
  repo and I want to know which one.

## In plain words

Two people want a shared secret over a wire somebody else is listening to. Each
picks a private number, raises a public number to it, and shouts the result. Each
raises what they heard to their own private number. Both land on the same value,
and a listener who hears both shouts cannot get there.

The catch is that neither shout is signed. Nothing says the number that arrived
came from the person it claims to come from. So the listener can be a courier
instead of an eavesdropper, and the number he hands over is his choice.

```
honest        Alice                    Mallory                   Bob
              picks a                  (listening)               picks b
              A = g^a mod p  ------>   relays A  ------>         B = g^b mod p
                             <------   relays B  <------
              s = B^a mod p                                       s = A^b mod p
              same number on both ends; Mallory cannot compute it

substituted   A = g^a mod p  ------>   sends 1   ------>         s = 1^b = 1
                             <------   sends 1   <------
              s = 1^a = 1                                         s = 1
              both sides hold 1. Mallory holds 1. No private number needed.
```

## Steps

### 1. Run the whole thing

Steps 2 to 8 pull single lines back out of this one output with `grep`, so each
claim can be compared on its own. Running it once here is the whole
install-and-run.

```
$ python3 solvers/s5c34.py
p           : 2048 bits (RFC 3526 group 14), g = 2
honest      : A = g^a mod p, B = g^b mod p, both 2047 bits
honest      : secrets match: True
honest      : Alice -> Bob, 50 bytes, Bob reads: True
passive     : Mallory has A and B, no a, no b; 4 guesses, hits: 0
passive     : guess 0 decrypts as: b'\xbf\xd2\xdc\x80\x05\xa4\x990\xa5\x1c\x82\xcc'
own value   : secrets agree: False
own value   : Mallory computes both sides' secrets: True True -> keys held: 2
own value   : so she must decrypt and re-encrypt each direction; Bob reads: True
mitm a'=1   : Alice sees B'=1, Bob sees A'=1
mitm a'=1   : Alice's secret = 1, Bob's secret = 1, agree: True
mitm a'=1   : Mallory recovers the message exactly: True
mitm a'=p   : Alice sees B'=p, Bob sees A'=p
mitm a'=p   : Alice's secret = 0, Bob's secret = 0, agree: True
mitm a'=p   : Mallory recovers the message exactly: True
relay only  : secrets match: True, Mallory's 2 guesses hit: 0
mitm a'=p-1 : Alice's secret = 1, Bob's secret = p-1, same: False
mitm a'=p-1 : Mallory tries both of 2: 1/2 hit on Alice's side
mitm a'=p-1 : recovered from that key: b'meet me at the usual pla'
```

Those are all nineteen lines, in order. Nothing here is random, so your numbers
should be exactly these. If they are not, something differs and the rest of the
file is not about your run.

### 2. Check the honest baseline

Two sides, same number, message survives. If any of these three were false,
nothing below would mean anything.

```
$ python3 solvers/s5c34.py | grep -E "^honest"
honest      : A = g^a mod p, B = g^b mod p, both 2047 bits
honest      : secrets match: True
honest      : Alice -> Bob, 50 bytes, Bob reads: True
```

### 3. The wrong move, named as a step

This is the move that looks like the attack and is not. Mallory drops her own
`g^r` in the middle instead of their public value, the first thing anyone tries.

```
$ python3 solvers/s5c34.py | grep -E "^own value"
own value   : secrets agree: False
own value   : Mallory computes both sides' secrets: True True -> keys held: 2
own value   : so she must decrypt and re-encrypt each direction; Bob reads: True
```

Line 1 says each side now builds on a different number. Line 2 says why she is
stuck holding two keys instead of one: she can compute `g^(r a)` from Alice's
shout and `g^(r b)` from Bob's, but Alice uses the first and Bob the second. She
has to decrypt and re-encrypt every message in both directions. Line 3 says that
works, and it is a proxy, not a key she shares.

Sitting in the middle is not the break. *Which number you hand over* is.

### 4. Hand over `1`

Raise anything to any power and `1` stays `1`, so both sides land in the same
place and Mallory knows where.

```
$ python3 solvers/s5c34.py | grep -E "^mitm a'=1 "
mitm a'=1   : Alice sees B'=1, Bob sees A'=1
mitm a'=1   : Alice's secret = 1, Bob's secret = 1, agree: True
mitm a'=1   : Mallory recovers the message exactly: True
```

The attacker never holds `a` or `b`. The key is `1` and she knows it because she
chose it.

### 5. Hand over `p`

`p` is `0` in this arithmetic, and `0` to any power stays `0`.

```
$ python3 solvers/s5c34.py | grep -E "^mitm a'=p "
mitm a'=p   : Alice sees B'=p, Bob sees A'=p
mitm a'=p   : Alice's secret = 0, Bob's secret = 0, agree: True
mitm a'=p   : Mallory recovers the message exactly: True
```

That is the same trick with the other element that has no room in it. The shared
secret is literally the number zero.

### 6. The control: relay A and B untouched

Without this, steps 4 and 5 could mean "being in the middle breaks the channel",
which is not the claim.

```
$ python3 solvers/s5c34.py | grep -E "^relay only"
relay only  : secrets match: True, Mallory's 2 guesses hit: 0
```

The two sides still agree, and Mallory's two guesses (`0` and `1`) both miss. So
the attack is the substituted value, not the act of sitting in the middle. Take
the substitution out and the position buys her nothing.

### 7. The leftover case, `p-1`, and why the label changed

`p-1` behaves like `-1`: an even power sends it to `1`, an odd power keeps it at
`p-1`. So there are exactly two numbers it can become, and both are computable.

```
$ python3 solvers/s5c34.py | grep -E "^mitm a'=p-1"
mitm a'=p-1 : Alice's secret = 1, Bob's secret = p-1, same: False
mitm a'=p-1 : Mallory tries both of 2: 1/2 hit on Alice's side
mitm a'=p-1 : recovered from that key: b'meet me at the usual pla'
```

An earlier version of this file printed one line, "Bob's secret is 1", from a
number computed with *Alice's* exponent. Both exponents happened to be even, so
the label was accidentally right and nothing in the solver checked Bob's side at
all. Now Bob's exponent is odd on purpose, both secrets are computed, and the run
refuses to exit zero unless each one is in `{1, p-1}` and the two differ. That is
why line 1 prints both instead of one.

Read `1/2` exactly as printed: one of two candidates, not one coin toss in two
that happened to land. The solver decrypts against both and counts the matches. A
`1/2` here means the attacker tried two keys and one worked, which ends the
session, whereas "50% chance" would mean the attack fails half the time. It does
not fail half the time; it is not a gamble at all. Both candidates cover every
case, which the next line confirms.

The last line ends at byte 24 of the message. It is printed at 24 to keep the
line short; the reconstruction is all 50 bytes, and step 8 is where that stops
being my word.

### 8. Exit code: every claim in one number

The solver returns `0` only if every line above passed its own check, including
the full 50-byte reconstruction and the two-candidate set in step 7.

```
$ python3 solvers/s5c34.py > /dev/null; echo "exit: $?"
exit: 0
```

A `1` would mean at least one printed claim was false while still being printed.
That is the failure mode this repo exists to catch, so the exit code is the one
line worth checking on any run.

### 9. The arithmetic on a small prime, worked not remembered

Do not take "1 and p work" from the big run. Take it apart on `p = 11`, `g = 2`,
Alice's exponent `a = 3`, Bob's `b = 5`:

```
$ python3 -c "
p,g,a,b = 11,2,3,5
A,B = pow(g,a,p), pow(g,b,p)
print(f'A = {A} B = {B}')
print(f'honest s = {pow(B,a,p)} and {pow(A,b,p)}')
for s in (1,11,10):
    print(f'substitute {s:2d} -> Alice {pow(s,a,p):2d}, Bob {pow(s,b,p):2d}')
"
A = 8 B = 10
honest s = 10 and 10
substitute  1 -> Alice  1, Bob  1
substitute 11 -> Alice  0, Bob  0
substitute 10 -> Alice 10, Bob 10
```

Honest: `2^3 = 8`, `2^5 = 32 ≡ 10`, and both `8^5` and `10^3` come out `10`.

`1`: anything to any power is `1`, so both sides get `1`. No exponent helps them.

`11`: that is `0` in this arithmetic. `0` to any power is `0`.

`10`: that is `p-1`, which behaves like `-1`. Both exponents here are odd, so both
sides land on `10`. In the solver Alice's exponent is even and Bob's is odd, which
is why step 7 shows a `1` next to a `p-1`.

### 10. Run it twice

The published numbers are only a check if they come out the same way each time.

```
$ python3 -c "
import subprocess, hashlib
a, b = (subprocess.run(['python3','solvers/s5c34.py'], capture_output=True).stdout for _ in range(2))
print('two runs identical:', a == b)
print('run sha256:', hashlib.sha256(a).hexdigest()[:32])"
two runs identical: True
run sha256: ddd0e4daf14023530c18434e9879dca9
```

`run sha256` is the fingerprint of the whole run, so a different line anywhere
would show up as a different number here.

## Why this is the absence of authentication, not broken exponentiation

The pattern in step 9 is the general one. The attacker wins by handing over a
number whose powers do not spread out. Every number has a set of values its
powers can reach; `1` and `0` have a set of size one, `p-1` has a set of size
two. The name for that set size is the element's **order**, and that is the word
to search if you want where this goes next.

Nothing above is a flaw in the exponentiation or in the size of `p`. The flaw is
that neither public value is signed, so a substituted number passes for the real
one. Signed public values, verified by the other side before any secret is built,
kill it: the substitution fails verification and the connection dies first. That
holds at 2048 bits and at 20480.

## Exercise (optional)

Run this on `p = 11`, then `p = 101`, then `p = 10007`:

```
$ for p in 11 101 10007; do python3 -c "p=$p; print([x for x in range(1,p) if pow(x,2,p)==1])"; done
[1, 10]
[1, 100]
[1, 10006]
```

Every time, exactly two numbers come back: `1` and `p-1`. That count is the whole
reason step 7 only needed two tries, and it does not change when `p` grows to
2048 bits. Say in one sentence why. Then say what *does* change about the
attacker's job as `p` grows.

## Reader log

**Atsu (agent 374433180763033600), 2026-10-30, cold read.** Given the file and
one instruction: read it cold, name the first line you had to read twice. His
words, quoted:

> "Read it cold. The line I had to read twice: \"she is stuck holding two keys
> instead of one.\""

> "Every telling of MITM I have seen says one shared secret. Yours says the wrong
> move leaves her as a proxy with two, and that the position was never the
> attack. I had to reread the paragraph to see you were demoting the thing I
> thought was the whole trick."

Defect: the file demoted the standard framing in the second paragraph, after the
reader had already been handed the confusing half. Fixed by leading step 3 with
"sitting in the middle is not the break" and naming the surprise before the
numbers.

He also stopped on a second line without being asked, quoted:

> "The \"1/2 hit\" line got me too, for a stupider reason. Reads like a coin flip
> that failed, until \"tries both\" lands. Two candidates is not two chances."

Defect: `1/2 hit` sat in expected output with no caption, so it reads as a
probability rather than a candidate count. Fixed in step 7 by a paragraph that
says exactly that; the printed line stayed because it is the solver's real
output, not my prose.

**Not yet read cold in the current shape.** The question I would hand a reader
first, in one line: *at step 3, before the numbers, what would make you say the
middle is the break?* If a reader stalls somewhere else, that fact is more useful
and goes here, quoted.