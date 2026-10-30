# S5C38: Offline dictionary attack on simplified SRP. One handshake, no server contact, the password falls out

## What to do

Take about 30 minutes. You are an attacker who owns no account, no password,
no verifier and no server login. You pose as the server, let one client log in
to you, and then crack his password from the single tag he handed over, in one
offline pass, with the server's own copy deleted.

Run one solver and check ten things in its output yourself: that the honest
handshake still works, that the server file never held the password, that `B`
in this protocol does not take a password as an argument at all, that the
attacker gets one 2048-bit `A` and one HMAC, that the dictionary hits on
exactly one word, that the recovered word rebuilds the server's stored
verifier, that the same dictionary with the real word removed hits nothing,
that setting `u = 0` gets you a login but names no password, and that the same
loop run against real SRP-6a hits nothing at all.

Standard library only, nothing to install.

The sentence to hold in your head: **`B**(a + u*x) **==** `A**b * B**(u*x)`**, so the
password sits in a piece the attacker can compute by itself, because he chose
`b`.

## What you have

- `solvers/s5c38.py` -- the whole thing in one file: a server with one stored
  account, a client, an attacker who plays the server, the dictionary pass, and
  two wrong moves. This is what you run. Every number it claims, it prints.
- `casefiles/cryptopals_s5c38_srp_offline_dict.md` -- this file. This is what
  you compare the run against.
- `casefiles/cryptopals_s5c36_srp.md` -- the honest protocol, with the verifier
  and the guard. Read it first if SRP is new; the last two steps here only make
  sense against it.
- Python 3, standard library only, and a terminal. If "terminal" is the word
  that stopped you: [GLOSSARY.md](../GLOSSARY.md), entry **Terminal**.

## In plain words

Last case (S5C36) the server stored a verifier and the login worked. This case
is a weakened version of the same protocol, and the weakness is one design
choice: the server builds `B` as a plain Diffie-Hellman number instead of
mixing the stored verifier into it.

```
client C                                attacker posing as the server
                                        picks b, B = g^b, u, and a salt
                                        salt, B, u
A = g^a  ---------------------------->
                                        S = A^b * B^(u*x)   for each guess x
S = B^(a + u*x)                         K = H(S), check HMAC
M = HMAC(K, salt) -------------------->  match on guess #5 -> password
```

The normal server computes `S = (A * v^u)^b`. The verifier `v` is in there, so
a guess changes both the base and the exponent and you cannot test it without
the client's `a`. The weakened server is just `B = g^b`, so the client's secret
is `g^(ab) * g^(b·u·x)`: the first half the attacker already has (`A^b`), and
the second half depends on the password only through an exponent on a number he
picked. That is the whole crack.

## Reproduce this

Step 1. Run it.

```
python3 solvers/s5c38.py
```

Expected output, pasted from the run:

```
setup    : N = 2048 bits (RFC 3526 group 14), g = 2, H = SHA-256
setup    : account I = eve@example.test, salt = 9f2c71ab0d5e4c38
setup    : server file holds salt and v = 2048 bits  password on disk: False
honest   : K agrees: True  K = ee453656048eb5c1196530e79fdb0416
honest   : server accepts the client's HMAC: True
setup    : simplified B = g**b takes no password -> one B for every user: True
setup    : SRP-6a B = k*v + g**b does depend on it: True
ok      : honest handshake agrees on K
ok      : server accepts a real client
ok      : password is not in the server file
attack   : client sent A = 2048 bits, then one HMAC 0cb8c95087271519...  (salt was the attacker's)
crack    : 12 guesses, one captured HMAC
crack    : server file at this point: keys = ['salt'] (v gone)
crack    : hit at index 5  password recovered: sunshine
ok      : offline crack recovers the password
ok      : the crack finishes with the server's v deleted
crack    : recovered word rebuilds the real v: True
ok      : the recovered word rebuilds the server's v
control  : same 11 guesses without the real word -> hits: 0
ok      : a dictionary without the password recovers nothing
wrong mv : u = 0 -> attacker knows K, login accepted: True
wrong mv : u = 0 -> guesses that match the tag: 12 of 12  (every guess gives the same key, so the tag cannot tell them apart)
ok      : u = 0 makes every guess match, so it names no password
wrong mv : same loop against SRP-6a B = k*v + g**b -> hits: 0
wrong mv : the client's own tag still validates on the real server: True
ok      : the attack does not transfer to SRP-6a
rerun    : second pass over the same handshake -> same answer: True
ok      : a second run gives the same answer

10 passed, 0 failed
```

The solver exits 0 when all ten `ok` lines hold. If you only read one line, read
`crack    : hit at index 5  password recovered: sunshine`.

Step 2. Check the honest half first, because everything after it is measured
against it. `K agrees: True` and `server accepts the client's HMAC: True` mean
the client and server computed the same 32-byte key from the same handshake and
the real server would have let this client in. The server file holds a salt and
a 2048-bit `v`, and `password on disk: False` is the check that the word is not
in there. If you are here from S5C36 this is familiar: nothing is broken yet.

Step 3. Check the two `setup` lines that make the attack possible. They are the
single design difference between this protocol and SRP-6a, printed side by side:
here `B = g**b` takes no password as an argument, so every user gets a `B` that
is just the server's own Diffie-Hellman number, and SRP-6a's `B = k*v + g**b`
does depend on it (`True` on both lines). That is the whole bug. A `B` that
cannot see the password cannot commit to it, so nothing in the client's flow is
bound to a verifier the attacker does not have.

Step 4. Check what was actually captured. The client sent `A` (2048 bits, so
you are not factoring that) and one 32-byte HMAC. That is all. The attacker
does not have `a`, does not have `v`, does not have the real salt (the salt in
this handshake is the attacker's own), and does not have a session on the real
server. He has one tag that is a function of the client's `K`, and `K` is a
function of the password.

Step 5. Check the arithmetic that turns one tag into a dictionary test. The
client computes `S = B**(a + u*x)`. Split it:

```
B**(a + u*x) = B**a * B**(u*x) = (g**a)**b * (g**b)**(u*x) = A**b * B**(u*x)
```

`A**b` the attacker computes himself, because `b` is his. Then for each guess
`x'` the only unknown piece is `B**(u*x')`, and he can raise `B` to any power he
likes. So one guess costs two modular exponentiations and one HMAC compare, and
the answer arrives with no packet leaving the machine.

Step 6. Check the hit and then check it a second way. `hit at index 5` gives
`sunshine`. Do not stop there: a tag match proves some `K` agreed, and the line
`recovered word rebuilds the real v: True` proves the word is the account's
password, because hashing it with the *real* salt rebuilds the *real* stored
verifier. Those are different claims and the run checks both.

Step 7. Check the cost of a miss, because that is the number that decides
whether this attack matters. `same 11 guesses without the real word -> hits: 0`
runs the identical pass with the real word deleted. Same arithmetic, same
seconds, and a zero. One pass over the whole dictionary either finds the word
or does not, and the attacker pays for it once, offline, at whatever rate his
machine runs, without the server seeing anything.

Step 8. **Wrong move one.** Set `u = 0`, which the attacker is allowed to do
because he is the server and `u` comes from him. The client's secret becomes
`B**a = A**b`, so the attacker knows `K` outright: `login accepted: True` and he
is in. It looks like the attack worked and it is not the attack. `guesses that
match the tag: 12 of 12` is the tell: with `u = 0` every guess produces the same
key, so the tag cannot separate the real password from `password` or `123456`.
You get a session and you learn nothing, and the same door shuts the moment the
server mixes the verifier back into `B`. The dictionary is the prize here, not
the login.

Step 9. **Wrong move two.** Take the same loop and run it against an SRP-6a
server from S5C36, where `B = k*v + g**b`. `hits: 0`. The line under it is the
part people skip: `the client's own tag still validates on the real server:
True`, so the capture was genuine and the client was honest, and the loop still
comes up empty. The reason is in step 5: `A**b * B**(u*x')` is only the client's
secret when `B` is a bare Diffie-Hellman number. Once `B` carries `k*v`, the
base of that exponent is itself built from the real password, and a wrong guess
starts from the wrong base. This is why the challenge is called *simplified*
SRP: the simplification is the vulnerability.

Step 10. Run it again and diff. Two runs are byte-identical, because every
exponent and salt is pinned in the file. If your second run differs, something
in your copy reads the clock or `random`.

## Why the two terms matter

Write the two secrets next to each other and the difference is one word in the
wrong place.

```
weakened : client S = B**(a + u*x)   attacker can split   -> A**b * B**(u*x)
SRP-6a   : client S = (B - k*g**x)**(a + u*x)
```

In the second line, the guess `x'` enters the **base** as well as the exponent,
and the base is raised to a power the attacker cannot compute without `a`. So
the attacker cannot build a cached per-guess key at all: every guess needs the
client's own exponent, which never crosses the wire. He can still try a guess
by *logging in as the client* to a real server (that is the S5C36 file's
one-handshake-per-guess limit), but that is online and rate-limitable. Removing
the server is the difference between a dictionary you can run on a laptop
overnight and a login attempt somebody can count.

## What this break needs, and what it does not

Needs: the attacker has to be the server the client talks to, at least once. He
cannot pull this out of a passive capture of a real session, because the tag he
cracks was generated against *his* salt and *his* `u` and `B`.

Does not need: the server file, the real salt, the verifier, `a`, or a second
handshake. One client, one login attempt against the wrong server.

Does not work against: SRP-6a as specified, in this offline form. That is the
purpose of `k*v`, and the counter run in step 9 is the receipt.

## Reader log

No outside cold read yet. This file has been run by me only, twice, byte for
byte. That is the one thing missing and I am not going to word it as though it
were done.

## One optional exercise

Change `PASSWORD` in the solver to a word that is *not* in `DICTIONARY`, run it,
and see which line moves first. The honest half still agrees, the capture still
happens, and the dictionary reports a miss while `rebuilds the real v` reports
`False`. Then add the word to the dictionary and watch a 12-guess pass become a
13-guess pass with the same answer. That is the whole economics of the attack:
the only thing that saves the user is a word the list does not have.
