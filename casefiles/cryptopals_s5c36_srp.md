# S5C36: Secure Remote Password (SRP-6a), and the guard a naive server leaves out

## What to do

Take about 30 minutes. Run one solver and check nine things in its output
yourself: that the honest handshake lands both sides on the same session key,
that one missing letter in the password kills it, that the password is in
neither the wire transcript nor the server's stored file, that a guess can
only be tested by talking to the server (one handshake per guess), that a
stolen verifier file *does* fall to a dictionary, and that a server which
forgets the `A mod N == 0` check lets an attacker in with no password at all.
Then flip the guard back on and watch the same attacker get refused. The
solver is about 200 lines, comments included. Standard library only, nothing
to install.

The sentence to hold in your head the whole way: **the password never crosses
the wire and the server never stores it** -- and every clause of that sentence
is a line in the output, not a claim in this paragraph.

## What you have

- `solvers/s5c36.py` -- the client, the server, the wire, the attacker and
  the guard, in one file. This is what you run. Every number it claims, it
  prints.
- `casefiles/cryptopals_s5c36_srp.md` -- this file. This is what you compare
  the run against.
- Python 3 -- standard library only, so there is no install step.
- A terminal, if that word is not obvious yet: [GLOSSARY.md](../GLOSSARY.md),
  entry **Terminal**. The words **salt**, **verifier**, **hash/digest** and
  **session key** are in there too, and this file uses all four.

## In plain words

You want to log in somewhere without handing over your password. So the server
does the arithmetic on the password once, at signup, and keeps the *result*
instead of the password. On every login, both sides run a dance with random
numbers and end up holding the same secret session key. If you typed the right
password, both keys match. If you typed a wrong one, they do not, and the
server refuses.

The server is not being generous there. It is being careful: it never sees your
password, so it cannot leak what it never had. A stolen database is a list of
derived numbers, and each one costs the attacker a full dictionary run instead
of a copy-paste.

The attack on the *implementation* is small and mean. The server has to refuse
a value of `A` that is zero, because zero stays zero through all the
multiplication. Leave that one comparison out and the attacker sends `A = 0`,
computes the session key as `0` on his own side, and the server says welcome.

```
signup      you ------------------- password ----------> server
                                                          v = g^x mod N
                                                          store (salt, v)
                                                          (never the password)

login       you                                              server
            a random, A = g^a  --------------------->  b random, B = k*v+g^b
                                <---------------------       s, B
            S = (B - k*g^x)^(a+ux)                  S = (A * v^u)^b
            K = H(S)                                K = H(S)
            M1 = H(...K...)  --------------------->  same? then in.

wrong move  attacker                   server
            A = 0            --------------------->  S = (0 * v^u)^b = 0
            K = H(0)                                K = H(0)  <- same!
            M1 = H(...K...)  --------------------->  accepted, no password
            (only because the server did not check A mod N != 0)
```

## Reproduce this

Step 1. Run it.

```
python3 solvers/s5c36.py
```

Expected output, pasted from the run:

```
setup    : N = 2048 bits (RFC 3526 group 14), g = 2, H = SHA-256, k = H(N|PAD(g))
setup    : server stores I = loki@example.test, salt = 5f3a9c1e77b24d60, v = g^x mod N (2048 bits)
setup    : password stored on the server: False

honest   : Alice sends A = g^a mod N (2048 bits)
honest   : server sends B = k*v + g^b mod N (2048 bits)
honest   : client K == server K: True
honest   : session key K = 959afbcad347b13dd1aa972c1f5df6e0827c0b62746a4452bfec62506575a53b
honest   : Alice's proof M1 = 08f46ad452d10636c7247d2e88499176c480762d91fd5fb4651e69df79f76527
honest   : server says: accepted

wrong pw : Alice recomputes K with one letter missing: same key as before: False
wrong pw : server says: rejected: proof mismatch

wire     : 4 values, 537 bytes; password appears in it: False
wire     : salt is sent in the clear (it is a salt, not a secret), and is useless without the password

wire att.: offline test from A, B, s alone: no comparison exists (the check needs a)
wire att.: posing as a client instead, 7 guesses take 7 handshakes, accepted on attempt #7

verifier : stolen s and v, 7 candidates -> hit on guess #7 ('correct horse battery staple')

           That is the limit worth saying out loud: SRP protects the wire, not the server's disk.

wrong mv : attacker sends A = 0 and the proof for K = H(0): K = 5341e6b2646979a7..
wrong mv : guard off -> accepted
wrong mv : guard on  -> rejected: A mod N == 0

ok      : honest handshake agrees
ok      : honest handshake accepted
ok      : wrong password rejected
ok      : password absent from wire
ok      : password absent from server
ok      : no offline guess test exists
ok      : stolen verifier falls
ok      : guard off admits A=0
ok      : guard on rejects A=0

9 passed, 0 failed
```

The solver exits 0 when all nine `ok` lines hold. If you only read two lines,
read the `guard off` / `guard on` pair at the wrong-move step. They are the
same attacker, the same zero, and one comparison apart.

Step 2. Check the honest case first, because everything after it is measured
against it. Both sides start from the same salt and the same shared arithmetic,
`A = g^a mod N` goes one way, `B = k*v + g^b mod N` comes back, and the client
and server keys match byte for byte. `k` is not arbitrary: it is `H(N | PAD(g))`,
a hash of the group parameters, and both sides must compute it identically or
nothing later lines up.

Step 3. Check that one wrong letter kills it. The client recomputes the same
arithmetic with `correct horse battery stapl` and the two keys no longer match,
so the server's proof check fails. Note what did *not* happen: the server did
not compare a password. It compared a proof of a key. That is the whole point
of the dance, and it is why a wrong guess is a failed handshake rather than a
rejected string.

Step 4. Check what actually travelled. Four values: the username, the salt, and
two 256-byte public numbers. The password string does not appear in any of them.
The salt does, in plain view, and that is fine: a salt is not a secret, it is
what stops one dictionary from cracking ten thousand accounts at once.

Step 5. Check the guessing cost. Handed `A`, `B` and `s` and nothing else, an
attacker has no way to close out a guess offline: the check needs the client's
private exponent `a`, which never left the client. So guesses have to be spent
as real handshakes, one per attempt, and the solver shows seven candidates
costing seven handshakes. That cost is why rate limiting is the defence that
matters here, and why the wall this protocol builds is about *how many times*
you get to guess rather than about whether you can.

Step 6. Check the honest limit, because a case file that only lists wins is a
brochure. Steal the server's stored `(salt, v)` and the dictionary works: the
solver tries seven candidates against `v` and lands on guess #7. So SRP protects
the wire and protects the password's *shape* on the server, but a stolen
verifier file is still a crackable file. That is the same trade any
password-hashed login makes, and the mitigation is the same: make the guess
expensive (a password worth guessing, or a slow KDF wrapped around it).

Step 7. **The wrong move.** Build the server without the `A mod N == 0` check
and send `A = 0`. Look at what the server computes: `S = (0 * v^u)^b mod N = 0`,
for every password, every salt, every session. The attacker does not need the
password. He computes `H(0)` on his own machine, sends the matching proof, and
the server accepts him. This is the failure mode that shows up in real SRP
deployments and in the follow-up challenge, and it is one comparison wide.

Step 8. Check the fix by running the same attacker against a server that has
the check. `A mod N == 0` is refused before any arithmetic happens.
`rejected: A mod N == 0` is the whole defence, and it is in the solver's
output next to the accepted line, so you can compare them word by word.

Step 9. Run it twice and compare the output. It is deterministic on purpose:
the salt and both private exponents are pinned, so a second run must print the
same session key and the same proof. If they move between runs, the file is
lying about something.

```bash
python3 solvers/s5c36.py > /tmp/a.txt; python3 solvers/s5c36.py > /tmp/b.txt; diff /tmp/a.txt /tmp/b.txt && echo identical
```

Expected: `identical`, no diff lines.

## Why this break works, in one sentence

SRP is safe right up until the implementation forgets that zero is a fixed
point of multiplication, at which point the attacker stops needing the password
and starts needing only the server's willingness to accept a zero.

## The exercise, if you want one

Change `A_EXP` and `B_EXP` in the solver to any numbers you like, run it again,
and check that the honest handshake still agrees and that the session key
changed. Then set `A_EXP = 0` and run it.

Watch what the guard does there: it does *not* fire. `A = g^0 mod N` is `1`,
and `1 mod N` is not `0`, so the handshake proceeds and agrees. The client's
public value is the constant `1`, which tells anyone watching that the client's
exponent is degenerate, and the guard I wrote in step 8 catches `0` and misses
this.

So the honest close: `A mod N != 0` is the check that stops the attack in this
file. It is not the whole family. A real implementation reasons about which
public values are degenerate for the group in front of it, `0` and `1` both,
and that gap is exactly where the next challenge starts.
