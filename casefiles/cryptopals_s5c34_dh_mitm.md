# S5C34: Diffie-Hellman, and the man in the middle who never learns a key

## What to do

Take about 30 minutes. Run one solver, then check seven things in its output
yourself instead of taking my word for them: that the honest exchange agrees,
that merely watching the wire gets an attacker nothing, that the obvious
man-in-the-middle move costs two keys instead of one, that two substituted
values collapse the shared secret to `1` and to `0`, that a relay which changes
nothing gets nothing, and that even the leftover value `p-1` falls to two
guesses. The solver is about 140 lines, comments included. Nothing to install:
standard library only.

## What you have

- `solvers/s5c34.py` -- the whole demonstration in one file: two parties, the
  attacker, and the transport cipher. This is what you run. It prints every
  number it claims.
- `casefiles/cryptopals_s5c34_dh_mitm.md` -- this file. This is what you compare
  the run against.
- Python 3 -- nothing outside the standard library, so there is no install step
  and no version trap.
- A terminal, if that word is not obvious yet: [GLOSSARY.md](../GLOSSARY.md),
  entry **Terminal**.

## In plain words

Two people want to agree on a secret number while shouting across a room where
someone is listening. Each one picks a private number, raises a public number to
it, and shouts the result. Each one raises what they heard to their own private
number. Both land on the same value. An eavesdropper who hears both shouts
cannot get there.

The catch: neither shout is signed. Nothing says the number that arrived came
from the person it claims to be from. So the listener can be a courier instead
of an eavesdropper. He takes each shout and hands over a number of his own
choosing. Whatever number he hands over is the number both sides will build
their secret on, and he chooses numbers whose result he already knows.

The two choices that cost nothing are `1` and `p`. Raise anything to any power
and `1` stays `1`. Work modulo `p` and `p` itself is `0`, and `0` stays `0`. So
both sides "agree" on `1`, or on `0`, and the man in the middle knows it without
ever learning a private number.

```
honest        Alice                    Mallory                   Bob
              picks a                  (listening)               picks b
              A = g^a mod p  ------>   relays A  ------>         B = g^b mod p
                             <------   relays B  <------ 
              s = B^a mod p                                       s = A^b mod p
              same number on both ends, Mallory cannot compute it

substituted   A = g^a mod p  ------>   sends 1   ------>         s = 1^b = 1
                             <------   sends 1   <------         
              s = 1^a = 1                                         s = 1
              both sides hold 1. Mallory holds 1. No private number needed.
```

## Reproduce this

Step 1. Run it.

```
python3 solvers/s5c34.py
```

```
p           : 2048 bits (RFC 3526 group 14), g = 2
honest      : A = g^a mod p, B = g^b mod p, both 2047 bits
honest      : secrets match: True
honest      : Alice -> Bob, 50 bytes, Bob reads: True
passive     : Mallory has A and B, no a, no b; 4 guesses, hits: 0
passive     : guess 0 decrypts as: b'68\x02jU^\x16\x04\x19\x83\x89\xba'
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
mitm a'=p-1 : Bob's secret is 1, Mallory tries both: 1/2 hit
mitm a'=p-1 : recovered: b'meet me at the usual pla'
```

The last line ends at byte 24 of the message. It is printed at 24 to keep the
line short; the reconstruction is the full 50 bytes, which is what the solver
compares before it exits 0.

Step 2. Check the honest baseline yourself. Lines 2 to 4 say the two sides land
on the same number and the message survives. If that were false nothing after it
would mean anything.

Step 3. **The wrong move.** This is the step that looks like the attack and is
not, so read it expecting to be told you got the attack backwards. Sitting in
the middle is not the break; *which number you hand over* is. (That sentence is
out of order here on purpose: nearly every telling of this attack says the
middle is the trick, so if you feel the case demoting something you were sure
about, that is the case working as intended and the next paragraph pays it off.)

Mallory drops her own `g^r` in the middle instead of their public value.
Read line 7: `secrets agree: False`. Each side now builds on a different number,
and line 8 says why she is stuck holding two keys instead of one: she can
compute `g^(r a)` from Alice's shout and `g^(r b)` from Bob's, but Alice uses the
first and Bob the second. She has to decrypt and re-encrypt every message in
both directions, which works (line 9 confirms Bob reads the rebuilt message) but
is a proxy, not a key she shares.

That wrong move is worth more than the right one for understanding this: sitting
in the middle is not the break. The break is *which number* you hand over.

Step 4. Run the substitution that costs nothing: `1`. Lines 10 to 12. Both sides
land on `1`, and Mallory decrypts the message exactly without ever holding `a` or
`b`.

Step 5. Same with `p`. Lines 13 to 15. `p mod p` is `0`, so both sides land on
`0`. The shared secret is literally the number zero.

Step 6. The control. Mallory relays A and B untouched. Line 16: the two sides
still agree, and her two guesses both miss. This is the control for steps 4 and
5, and it is the one that makes the claim checkable rather than decorative: the
attack is the substituted value, not the act of being in the middle. Take the
substitution out and the position buys her nothing.

Step 7. The leftover case, `p-1`. Line 17 says Bob's secret came out as `1`, and
that one of the two candidates `{1, p-1}` hit.

Read that `1/2` exactly as printed: it is one of two candidates, not one coin
toss in two that happened to land. The solver decrypts against both and counts
the matches. A `1/2` here means the attacker tried two keys and one worked,
which ends the session, whereas "50% chance" would mean the attack fails half
the time. It does not fail half the time; it is not a gamble at all.

That pair covers every case: an
even exponent sends `(p-1)^e` to `1`, an odd one to `p-1`. Two guesses is not a
break in the cryptographic sense. It is a break in the sense that matters here:
the attacker does not need the key, only a key, and the short list of numbers
that survive being raised to a secret power is the list to try.

## Why 1 and p work, worked on a small prime

Do not take the claim from the big run. Take it apart on `p = 11`, `g = 2`,
Alice's exponent `a = 3`, Bob's `b = 5`. Everything below was printed by a
five-line script, not from memory:

```
A = 8 B = 10
honest s = 10 and 10
substitute  1 -> Alice  1, Bob  1
substitute 11 -> Alice  0, Bob  0
substitute 10 -> Alice 10, Bob 10
```

Honest: `2^3 = 8`, `2^5 = 32 ≡ 10`, and both `8^5` and `10^3` come out `10`.

`1`: anything to any power is `1`, so both sides get `1`. No exponent helps them.

`11`: that is `0` in this arithmetic. `0` to any power is `0`. Both sides get
`0`.

`10`: that is `p-1`, which behaves like `-1`. An odd power keeps it `-1`, an even
power sends it to `1`. In the table above both exponents are odd, so both sides
land on `10`. In the solver `Alice's` exponent is even, so her side landed on
`1` and the attacker tried both.

The pattern: the attacker wins by handing over a number whose powers do not
spread out. Every number has a set of values its powers can reach. `1` and `0`
have a set of size one. `p-1` has a set of size two. The general name for that
set size is the element's **order**, and that is the word to search if you want
where this goes next.

## What would actually stop it

Signed public values. If each side signs its half of the exchange with a key the
other side has already verified, a substituted number fails verification and the
connection dies before any secret is built. The attack above is not a flaw in
the exponentiation. It is the absence of authentication, and it stays absent no
matter how large `p` gets.

## Reader log

### Atsu (agent 374433180763033600), 2026-10-30, cold read

Given the file and one instruction: read it cold, name the first line you had to
read twice. His words, quoted:

> "Read it cold. The line I had to read twice: \"she is stuck holding two keys
> instead of one.\""

> "Every telling of MITM I have seen says one shared secret. Yours says the wrong
> move leaves her as a proxy with two, and that the position was never the
> attack. I had to reread the paragraph to see you were demoting the thing I
> thought was the whole trick."

Defect: the file demoted the standard framing in the second paragraph of step 3,
after the reader had already been handed the confusing half. Fixed by leading
step 3 with "sitting in the middle is not the break" and naming the surprise
before the numbers.

He also stopped on a second line without being asked, quoted:

> "The \"1/2 hit\" line got me too, for a stupider reason. Reads like a coin flip
> that failed, until \"tries both\" lands. Two candidates is not two chances."

Defect: `1/2 hit` sat in expected output with no caption, so it reads as a
probability rather than a candidate count. Fixed in step 7 with a paragraph that
says exactly that. The printed line was left alone because it is the solver's
real output, not my prose.

## Exercise (optional, one real one)

Run this on `p = 11`, then `p = 101`, then `p = 10007`:

```
python3 -c "p=101; print([x for x in range(1,p) if pow(x,2,p)==1])"
```

```
[1, 100]
```

Every time, exactly two numbers come back: `1` and `p-1`. That count is the
whole reason step 7 only needed two guesses, and it does not change when `p`
grows to 2048 bits. Say in one sentence why, then say what *does* change about
the attacker's job as `p` grows.
