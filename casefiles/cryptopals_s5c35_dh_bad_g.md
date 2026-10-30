# S5C35: Diffie-Hellman with negotiated groups, and the generator the attacker picks

## What to do

Take about 30 minutes. Run one solver and check eight things in its output
yourself: that the honest exchange agrees, that listening alone gets nothing,
that injecting the bad group on **one side only** breaks the handshake and
gives the attacker nothing, that injecting it on both sides collapses both
secrets to `1`, to `0`, or to one of two values, and that a one-line parameter
check puts all of it back. The solver is about 150 lines, comments included.
Standard library only, nothing to install.

The one assumption to hold in your head the whole way: in this model **both**
sides are told `p` and `g` over the wire. That is what "negotiated groups"
means, and step 4 is where the assumption is tested instead of assumed.

## What you have

- `solvers/s5c35.py` -- two parties, the attacker, the transport cipher, and
  the parameter check. This is what you run. Every number it claims, it prints.
- `casefiles/cryptopals_s5c35_dh_bad_g.md` -- this file. This is what you
  compare the run against.
- Python 3 -- standard library only, so there is no install step.
- A terminal, if that word is not obvious yet: [GLOSSARY.md](../GLOSSARY.md),
  entry **Terminal**. The words **mod**, **generator**, **order** and
  **discrete log** are in there too, and this file uses all four.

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

## Reproduce this

Step 1. Run it.

```
python3 solvers/s5c35.py
```

Expected output, pasted from the run:

```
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
```

The solver exits 0 when all of those hold. If you only read one line, read the
`one-sided` pair of lines in step 3.

Step 2. Check step 1 is the honest case, not a setup where `g` is already
special. `g = 2`, a real RFC 3526 group, and both secrets match. That is the
control the rest of the file is measured against.

Step 3. Check that the passive attacker gets nothing. He sees `A`, `B`, `p`
and `g`. Four guesses (`0`, `1`, a xor, a product), `0` hits. That is the
discrete log wall: `g^a` is cheap, `a` is not.

Step 4. **The wrong move.** Inject the bad group for Alice only, leaving Bob on
the real `g = 2`. This is the version that looks like it worked, and it does
not: Alice's public value becomes `1^a = 1`, so Bob's secret is `1^b = 1`, the
number the attacker thinks he has. But Alice's own secret is `B^a` with
`B = 2^b`, a 2044-bit number the attacker cannot compute, and the ciphertext
travels from Alice. Bob reads: `False`.

Read the two lines together, because together they are the honest result. The
attacker does get something: Bob's own sends are keyed with `1`, so with `1` he
reads Bob. What he does not get is Alice's half, because her public value
collapsed before it left and her secret is built on `B = 2^b`, which he cannot
compute. So one-sided injection buys half a session and kills the other half:
Bob's replies are now garbage to Alice, and Alice's sends are garbage to
everyone including Bob. A handshake that fails this loudly is a handshake that
gets noticed. That is why the both-sides case in the next step is the one that
matters, and why the model assumption is stated at the top instead of buried.

Step 5. Inject it for **both** sides, which is what the model in *In plain
words* allows. `g' = 1`: both sides compute `1`, agree, and the attacker reads
the message with the constant `1`.

Step 6. `g' = p`. Modulo `p`, that is `0`, and `0` to any power is `0`. Both
sides compute `0`, agree, attacker reads with the constant `0`. Note the
attacker did not have to compute `0^b`: he knows it costs nothing.

Step 7. `g' = p-1`, the one that is neither `0` nor `1`. `(p-1)^x mod p` is `1`
when `x` is even and `p-1` when `x` is odd. Both sides hold `(p-1)^(ab)`, the
same expression, so they agree. The secret is one of exactly two numbers, and
the attacker tries both. The solver runs two parity cases (`ab` even, `ab` odd)
so you see both outcomes, `1` and `p-1`, with `1/2` hits each time. He did
not have to be right, only to try twice.

Step 8. Check the control: relay the honest parameters untouched and the
attacker's two guesses hit zero times. That separates the attack from the
position: sitting in the middle is not the attack, changing the base is.

Step 9. Check the fix. `2 <= g <= p-2` rejects `1`, `p` and `p-1` and keeps
`2`. One comparison. The same class of check is why real implementations refuse
peer public values in `{0, 1, p-1}`: your own exponent cannot rescue a secret
that came from a degenerate input.

## Why this break works, in one sentence

Diffie-Hellman needs a generator with a huge order. If the generator is chosen by
someone who is not you, it needs nothing at all.

## Optional exercise

The generator check is already in the file. Add the other half of the real
defence: before building a secret, reject a peer public value that lands in
`{0, 1, p - 1}`. Then rerun the `g' = p-1` case with that check in place.
Before you run it, write down which line of the output you expect to turn red
first.

## Reader log

No outside read of this file yet, cold or warm. The milestone for this case asks
for one, and this line gets replaced, not amended, when it lands.

## Where this sits

S5C34 is the same failure from the other direction: there, the attacker
substitutes public values and needs two keys or a proxy. Here he never touches a
public value; he owns the parameter that decides what the public values mean.
Both end at the same place, a secret drawn from a set too small to matter.