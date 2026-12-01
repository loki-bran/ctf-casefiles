# S5C38: one login to a server of his own, twelve guesses, and the password falls out at home

## What to do

- You own no account, no password, no verifier and no login to the real server.
  You stand up a fake one, let a client log in to it once, and then name his
  password from the single tag he handed over, with no packet leaving the
  machine.
- Job: get the password. Not "a login", not "a session" - the word, rebuilt
  against the real account.
- You need `python3` and nothing else: standard library, no network, no data
  files, no install step. Every command runs from the repo root.
- The sentence to hold in your head: `B**(a + u*x) == A**b * B**(u*x)`, so the
  password sits in a piece the attacker can compute for himself, because he
  chose `b`. Step 4 does that split by hand on numbers small enough to check
  without a machine.
- Steps 2 and 3 are the honest half, and they have to stay green: the real
  server accepts the real client, and the two `B` functions take different
  arguments, which is the entire bug. Step 5 is the capture, a 2048-bit `A` and
  one HMAC. Step 6 is the pass: twelve guesses, hit at index 5.
- Step 9 is the wrong move that looks like the attack and is not (`u = 0`: every
  guess matches, so it names nothing). Step 11 is the control that turns three
  checks red and leaves the honest half green. Step 12 runs it twice and prints
  `identical`.
- If you read one line of the run, read
  `crack    : hit at index 5  password recovered: sunshine`, then follow step 7
  to see why a tag match alone is not yet the password.

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are machine output.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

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
is `g^(ab) * g^(b*u*x)`: the first half the attacker already has (`A^b`), and
the second half depends on the password only through an exponent on a number he
picked. That is the whole crack.

## Steps

### 1. Run the whole thing

```
$ python3 solvers/s5c38.py
setup    : N = 2048 bits (RFC 3526 group 14), g = 2, H = SHA-256
setup    : account I = eve@example.test, salt = 9f2c71ab0d5e4c38
setup    : server file holds salt and v = 2048 bits  password on disk: False
honest   : K agrees: True  K = ee453656048eb5c1196530e79fdb0416
honest   : server accepts the client's HMAC: True
setup    : B_simplified(b)  takes: ['b']
setup    : B_srp6a(b, salt, password) takes: ['b', 'salt', 'password']
setup    : so simplified B is one number for every user: True  (nothing else to pass in)
setup    : SRP-6a B changes with the password: True
ok      : honest handshake agrees on K
ok      : server accepts a real client
ok      : password is not in the server file
ok      : simplified B cannot see the password at all
attack   : client sent A = 2048 bits, then one HMAC 0cb8c95087271519...  (salt was the attacker's)
crack    : 12 guesses, one captured HMAC
crack    : hit at index 5  password recovered: sunshine
ok      : offline crack recovers the password
crack    : same tag, checked against the account's real salt -> hits: 0
ok      : the capture alone cracks it, with the server's real salt useless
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

11 passed, 0 failed
```

The solver exits 0 when all eleven `ok` lines hold. If you only read one line,
read `crack    : hit at index 5  password recovered: sunshine`.

### 2. The honest half first

```
$ python3 solvers/s5c38.py | grep -E "^setup|^honest"
setup    : N = 2048 bits (RFC 3526 group 14), g = 2, H = SHA-256
setup    : account I = eve@example.test, salt = 9f2c71ab0d5e4c38
setup    : server file holds salt and v = 2048 bits  password on disk: False
honest   : K agrees: True  K = ee453656048eb5c1196530e79fdb0416
honest   : server accepts the client's HMAC: True
setup    : B_simplified(b)  takes: ['b']
setup    : B_srp6a(b, salt, password) takes: ['b', 'salt', 'password']
setup    : so simplified B is one number for every user: True  (nothing else to pass in)
setup    : SRP-6a B changes with the password: True
```

Both sides computed the same 32-byte key from the same handshake and the real
server would have let this client in, and the server's file holds a salt and a
2048-bit `v` with `password on disk: False`. Nothing is broken for the person
who owns the password. Everything after this line is measured against it.

### 3. The design difference, printed as function signatures

```
$ python3 solvers/s5c38.py | grep -E "B_simplified|B_srp6a|simplified B|SRP-6a B changes|simplified B cannot"
setup    : B_simplified(b)  takes: ['b']
setup    : B_srp6a(b, salt, password) takes: ['b', 'salt', 'password']
setup    : so simplified B is one number for every user: True  (nothing else to pass in)
setup    : SRP-6a B changes with the password: True
ok      : simplified B cannot see the password at all
```

This is the whole bug, and it used to be a sentence with the word `True` typed
into it. Now it is the argument list each `B` actually takes: the simplified
one has no place to put a password, and the SRP-6a one does, and the check
behind it fails if either signature loses that shape. A `B` that cannot see the
password cannot commit to it, so nothing in the client's flow is bound to a
verifier the attacker does not have.

### 4. The split, by hand, on numbers you can check in your head

```
$ python3 -c "
p,g,a,b,u,x = 23,5,3,7,2,4
print(f'p = {p}  g = {g}  a = {a}  b = {b}  u = {u}  x = {x}')
client = pow(g, b*(a+u*x), p)
attacker = (pow(pow(g,a,p), b, p) * pow(pow(g,b,p), u*x, p)) % p
wrong = (pow(pow(g,a,p), b, p) * pow(pow(g,b,p), u*(x+1), p)) % p
print(f'client   B**(a+u*x)      = {client}')
print(f'attacker A**b * B**(u*x) = {attacker}  same: {client==attacker}')
print(f'same with x+1            = {wrong}  same: {client==wrong}')
"
p = 23  g = 5  a = 3  b = 7  u = 2  x = 4
client   B**(a+u*x)      = 22
attacker A**b * B**(u*x) = 22  same: True
same with x+1            = 10  same: False
```

`B**(a + u*x) = B**a * B**(u*x) = (g**a)**b * (g**b)**(u*x) = A**b * B**(u*x)`.
The attacker owns `b`, so `A**b` costs him one exponentiation, and the second
term raises a number he chose to a power that contains the password. Guess `x`
wrong and the answer moves, which is the last line and the reason a dictionary
is possible at all.

### 5. What the attacker captured

```
$ python3 solvers/s5c38.py | grep -E "^attack"
attack   : client sent A = 2048 bits, then one HMAC 0cb8c95087271519...  (salt was the attacker's)
```

That is the entire haul: a 2048-bit `A` (not factorable) and one 32-byte HMAC.
No `a`, no `v`, no real salt, no session on the real server. One tag that is a
function of the client's `K`, and `K` is a function of the password.

### 6. The pass, and the word it lands on

```
$ python3 solvers/s5c38.py | grep -E "^crack"
crack    : 12 guesses, one captured HMAC
crack    : hit at index 5  password recovered: sunshine
crack    : same tag, checked against the account's real salt -> hits: 0
crack    : recovered word rebuilds the real v: True
```

Line 2 is the hit. Line 3 is the control I had to add: the tag was made with
the attacker's salt, so checking it against the account's real salt gives zero
hits. That is the run behind "the server's file is not needed" - the attacker's
own salt is the key, and the real one buys nothing. Line 4 is step 8's claim
underneath the hit, and the two hit lines exist because they prove different
things.

### 7. A tag match is not a password yet

```
$ python3 solvers/s5c38.py | grep -E "rebuilds"
crack    : recovered word rebuilds the real v: True
ok      : the recovered word rebuilds the server's v
```

Do not stop at the hit. A matching tag proves some `K` agreed with the client's
`K`, and this line proves the word is the account's password, because hashing it
with the *real* salt rebuilds the *real* stored verifier. The verifier was
deleted before the pass started (the solver never put it in the dictionary
loop), so this is a check against the server, done after the fact.

### 8. The cost of a miss

```
$ python3 solvers/s5c38.py | grep -E "^control"
control  : same 11 guesses without the real word -> hits: 0
```

The identical pass with the real word deleted: same arithmetic, same seconds, a
zero. One pass over a dictionary either finds the word or does not, and the
attacker pays for it once, at whatever rate his machine runs, with the server
seeing nothing. No false positives either, which is the half that makes it a
dictionary attack and not a fishing trip.

### 9. Wrong move one: `u = 0`

```
$ python3 solvers/s5c38.py | grep -E "u = 0"
wrong mv : u = 0 -> attacker knows K, login accepted: True
wrong mv : u = 0 -> guesses that match the tag: 12 of 12  (every guess gives the same key, so the tag cannot tell them apart)
ok      : u = 0 makes every guess match, so it names no password
```

The attacker is the server, so `u` is his. Set it to zero and the client's
secret collapses to `B**a = A**b`: he knows `K` outright and the login works.
It looks like the attack, and it is not. All twelve guesses match, which is the
tell: the tag cannot separate `sunshine` from `123456`, so you get a session and
learn nothing. The dictionary is the prize here, not the login.

### 10. Wrong move two: carry the loop to SRP-6a

```
$ python3 solvers/s5c38.py | grep -E "same loop|still validates"
wrong mv : same loop against SRP-6a B = k*v + g**b -> hits: 0
wrong mv : the client's own tag still validates on the real server: True
```

Same dictionary, same function, against the full protocol where
`B = k*v + g**b`. The second line is the part people skip: the capture was
genuine and the client was honest, and the loop still comes up empty. Writing
the two secrets next to each other says why:

```
weakened : client S = B**(a + u*x)   attacker can split   -> A**b * B**(u*x)
SRP-6a   : client S = (B - k*g**x)**(a + u*x)
```

In the second line the guess enters the **base** as well as the exponent, and
the base is raised to a power the attacker cannot compute without `a`. There is
no cached per-guess key to build. He can still try a guess by logging in as the
client to a real server (that is S5C36's one-handshake-per-guess limit), but
that is online and rate-limitable. This is why the challenge is called
*simplified* SRP: the simplification is the vulnerability.

### 11. The control that fails

```
$ sed 's/pow(A_c, A_b, N)/pow(A_c, A_b \/\/ 2, N)/' solvers/s5c38.py > /tmp/s38_neg.py; python3 /tmp/s38_neg.py | grep -E "^FAIL|passed"
FAIL    : offline crack recovers the password
FAIL    : the capture alone cracks it, with the server's real salt useless
FAIL    : the recovered word rebuilds the server's v
8 passed, 3 failed
```

Change one thing: the attacker uses half of his own exponent in the guess loop,
so `A**b` is the wrong number. He is still a stranger with no password, and the
pass now finds nothing, which is what a good check should say. Three checks go
red and the honest half stays green, so the red is about the crack and nothing
else. (The `u = 0` line stays green through this, which is correct: with `u = 0`
the exponent drops out entirely.)

### 12. Run it twice

```
$ python3 solvers/s5c38.py > /tmp/a.txt; python3 solvers/s5c38.py > /tmp/b.txt; diff /tmp/a.txt /tmp/b.txt && echo identical
identical
```

Both exponents, `u`, and the salt are pinned in the file, so both runs must
print the same bytes. If your second run differs, something in your copy reads
the clock or a random source.

## Why this break works, in one sentence

A server that sends `B = g**b` hands out a number with no password in it, so one
captured proof tag can be tested against every word in a list with the server
gone and nothing to rate-limit.

## What this break needs, and what it does not

Needs: the attacker has to be the server the client talks to, at least once. He
cannot pull this out of a passive capture of a real session, because the tag he
cracks was generated against *his* salt and *his* `u` and `B`.

Does not need: the server file, the real salt, the verifier, `a`, or a second
handshake. One client, one login attempt against the wrong server.

Does not work against: SRP-6a as specified, in this offline form. That is the
purpose of `k*v`, and step 10 is the receipt.

## Exercise (optional)

Change `PASSWORD` in the solver to a word that is *not* in `DICTIONARY`, run it,
and predict which line moves first. The honest half still agrees, the capture
still happens, and the dictionary reports a miss while `rebuilds the real v`
reports `False`. Then add the word to the list and watch a 12-guess pass become
a 13-guess pass with the same answer. That is the whole economics of the attack:
the only thing that saves the user is a word the list does not have.

## Reader log

**2026-11-18, no outside reader in this shape.** The question I would put to a
reader first, in one line: *at step 3, does the function signature convince you
that simplified `B` is the bug, or do you still want it done to numbers before
you believe it?* If you stall somewhere else, that is the more useful fact and
it goes here, quoted.

Two defects this conversion found, both in the solver's own checks:
- `setup : simplified B = g**b takes no password -> one B for every user: True`
  was a `True` typed into an f-string. Nothing computed it. It is now two
  signatures and a check that would fail if the simplified `B` grew a password
  argument.
- `ok("the crack finishes with the server's v deleted", hits == [PASSWORD])` was
  the exact same predicate as the check above it, wearing a different label. It
  measured nothing about `v`. It is now the real-salt run in step 6, which can
  actually come back non-empty.

Thin spots I know about, written down rather than guessed at:
- the attack is one attacker and one account. Nothing here measures a real
  deployment, and the pinned exponents are chosen, not searched.
- step 8's control only shows the absence of false positives. It cannot show
  that the word is in the list, which step 6 does.