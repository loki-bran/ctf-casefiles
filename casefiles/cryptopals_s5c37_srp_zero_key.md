# S5C37: the login that accepts one typed number in place of every password

## What to do

Take about twenty-five minutes. You are the attacker, and you do not have the
password, the verifier, the salt guess or an account. Run one solver, then check
ten things in its output yourself: that the server holds two real accounts with
two different stored verifiers, that the honest logins still work, that sending
`A = 0` makes the server and you land on the *same* secret for both accounts,
that the two session keys really are equal and not just the same zero, that the
key you get that way is byte-identical across accounts, that you end up with a
session and still no password, that a guard written as `if A == 0` still lets
you in, and that `A % N != 0` is what actually stops it.

Job: end up logged in to both accounts on that server, having typed one number
and never touched a password.

You need `python3` and nothing else. Standard library only, no network, no data
files, no install step.

The sentence to hold in your head: **zero survives multiplication**, so any
secret computed as `something * A` is zero the moment `A` is.

`$` starts a command you type. Unmarked lines under it are machine output. A
`c`-tagged box is the target's source quoted. The picture is a drawing.

## What you have

- `solvers/s5c37.py` -- two accounts, a server, an attacker with no password,
  and three spellings of the same guard, in one file. This is what you run.
  Every number it claims, it prints.
- `casefiles/cryptopals_s5c37_srp_zero_key.md` -- this file. This is what you
  compare the run against.
- `casefiles/cryptopals_s5c36_srp.md` -- the honest protocol first. Read that
  one if SRP is new to you; this file assumes you know what `A`, `B`, `v` and
  `u` are, and it does not re-teach them.
- Python 3, standard library only, and a terminal. If "terminal" is the word
  that stopped you: [GLOSSARY.md](../GLOSSARY.md), entry **Terminal**.

## In plain words

The last file had the honest login system and one missing comparison. This file
is what an attacker does with that missing comparison, starting from nothing.

He does not need the password. He does not need the stolen file. He opens a
login, the server sends back the two numbers it sends to anyone (`s` and `B`),
and he answers with `A = 0`. Now both sides are multiplying by zero, so both
sides arrive at the same secret, and he can prove he holds it without knowing
anything.

```
attacker                         server (one account, any account)
                                 s, B  <-- sent to anybody who asks
A = 0  ------------------------>
S = 0    (he just types it)      S = (0 * v^u)^b mod N = 0
K = H(0)                         K = H(0)
M1 = H(user, s, A, B, K) ------> proof matches -> accepted
                                 no password was ever involved

same trick, second account:  S = 0 again, K = H(0) again, same 32 bytes
```

The part worth sitting with: it is not one account. The key is `H(0)` on every
account on that server, whether the password is `hunter2` or forty characters
long, because zero does not care what you multiply it by.

## Steps

### 1. Run the whole thing

```
$ python3 solvers/s5c37.py
setup    : N = 2048 bits (RFC 3526 group 14), g = 2, H = SHA-256
setup    : 2 accounts, different passwords, different salts
setup    : eve@example.test   salt = 5f3a9c1e77b24d60  v = 2047 bits  password on disk: False
setup    : admin@example.test salt = 0b8d21f4c6ea7395  v = 2047 bits  password on disk: False
setup    : the two verifiers are different: True

honest   : eve@example.test   -> accepted
honest   : admin@example.test -> accepted

attack   : eve@example.test   A = 0 -> server S = 0, attacker S = 0, same: True
attack   : eve@example.test   server K == attacker K: True
attack   : eve@example.test   no password, no verifier -> accepted
attack   : admin@example.test A = 0 -> server S = 0, attacker S = 0, same: True
attack   : admin@example.test server K == attacker K: True
attack   : admin@example.test no password, no verifier -> accepted
attack   : K is H(0) and identical on both accounts: True  K = 5341e6b2646979a70e57653007a1f310169421ec9bdd9f1a5648f75ade005af1
attack   : what he gets: a session. password recovered: False

wrong mv : guard written as "if A == 0: reject", the right idea in the wrong test
wrong mv : A = 0  -> rejected: A == 0
wrong mv : A = N  -> accepted (guard was A == 0, not A % N)
wrong mv : A = N as admin, with no password, is still S = 0

fix      : guard A % N != 0 catches 0: True  N: True  2N: True  N*N: True
fix      : with that guard, A = N  -> rejected: A mod N == 0
fix      : a startswith("rejected") test cannot tell the two reasons apart:
fix      :   'rejected: A mod N == 0' -> startswith rejected: True
fix      :   'rejected: proof mismatch' -> startswith rejected: True
fix      : so the checks below compare the exact string 'rejected: A mod N == 0'
fix      : the client has the mirror check: B % N != 0 must also be rejected, or the server can pin the key the same way

ok      : two accounts, two verifiers
ok      : passwords not on the server
ok      : honest logins accepted
ok      : A = 0 gives S = 0 on both accounts
ok      : server K equals attacker K on both accounts
ok      : both logins accepted with no password
ok      : attack yields a session, not the password
ok      : wrong guard (A == 0) admits A = N
ok      : correct guard rejects every multiple of N
ok      : correct guard blocks the attack

10 passed, 0 failed
```

The solver exits 0 when all ten `ok` lines hold and prints how many failed. Every
line above is produced by that one command; the steps below run it again with a
`grep` so you can look at one claim at a time instead of trusting the summary.

### 2. The honest baseline first

```
$ python3 solvers/s5c37.py | grep -E "^setup|^honest"
setup    : N = 2048 bits (RFC 3526 group 14), g = 2, H = SHA-256
setup    : 2 accounts, different passwords, different salts
setup    : eve@example.test   salt = 5f3a9c1e77b24d60  v = 2047 bits  password on disk: False
setup    : admin@example.test salt = 0b8d21f4c6ea7395  v = 2047 bits  password on disk: False
setup    : the two verifiers are different: True
honest   : eve@example.test   -> accepted
honest   : admin@example.test -> accepted
```

Both accounts log in honestly, so nothing is broken for people who own the
password, and every claim after this is measured against that line. The two
verifiers are different numbers and neither contains the password text, so the
server is doing the SRP thing correctly. It has exactly one hole.

### 3. The arithmetic that makes the hole work

```
$ python3 solvers/s5c37.py | grep -E "A = 0 -> server S"
attack   : eve@example.test   A = 0 -> server S = 0, attacker S = 0, same: True
attack   : admin@example.test A = 0 -> server S = 0, attacker S = 0, same: True
```

The server's secret is `S = (A * v^u)^b mod N`. Put `A = 0` into it and the
whole product is zero whatever `v`, `u` and `b` are. The solver prints the
server's value and the attacker's value side by side, and the attacker's side is
the literal `0` in the code, because he derived nothing. That is the whole
attack: one number typed in.

### 4. The key, not just the secret

```
$ python3 solvers/s5c37.py | grep -E "server K =="
attack   : eve@example.test   server K == attacker K: True
attack   : admin@example.test server K == attacker K: True
```

`S` being zero on both sides is not the break by itself. The break is that both
sides then hash the same bytes, so the server's own `K` equals the attacker's
`K` on a real account. This line is printed per account because it was missing:
the check used to compare the attacker's key to the attacker's key, which is
equal at any constant he types. Step 8 is the run that shows the difference.

### 5. One key, every account

```
$ python3 solvers/s5c37.py | grep -E "K is H\(0\)|what he gets"
attack   : K is H(0) and identical on both accounts: True  K = 5341e6b2646979a70e57653007a1f310169421ec9bdd9f1a5648f75ade005af1
attack   : what he gets: a session. password recovered: False
```

Two different passwords, two different salts, two different `v`, two different
`B`, one 32-byte key. Any proof built from that key works, so a single forged
handshake opens every account on the same server.

Then the honest limit, in the second line: `password recovered: False`. You get
a session as the user. You do not learn the password, and you cannot recompute
`v`, so you cannot repeat the trick against a server that has the guard. It is a
login, not a credential. Worth saying out loud, because "broken SRP" gets
written up as if the attacker walks off with the password, and he does not.

### 6. The wrong move, named as a step

```
$ python3 solvers/s5c37.py | grep -E "^wrong mv"
wrong mv : guard written as "if A == 0: reject", the right idea in the wrong test
wrong mv : A = 0  -> rejected: A == 0
wrong mv : A = N  -> accepted (guard was A == 0, not A % N)
wrong mv : A = N as admin, with no password, is still S = 0
```

Put the guard in, and write it as `if A == 0: reject`. That is the fix you write
from memory, and it is the wrong test. It catches the literal zero and waves
through `A = N`, because `N mod N` is also zero and the server's product is
still zero. The lines run: `A = 0` refused, `A = N` accepted, and `A = N` as
admin with no password still lands on `S = 0`. A guard that stops the demo and
not the attack is the failure mode this step exists to show.

### 7. The test that actually holds, and the check around it

```
$ python3 solvers/s5c37.py | grep -E "^fix"
fix      : guard A % N != 0 catches 0: True  N: True  2N: True  N*N: True
fix      : with that guard, A = N  -> rejected: A mod N == 0
fix      : a startswith("rejected") test cannot tell the two reasons apart:
fix      :   'rejected: A mod N == 0' -> startswith rejected: True
fix      :   'rejected: proof mismatch' -> startswith rejected: True
fix      : so the checks below compare the exact string 'rejected: A mod N == 0'
fix      : the client has the mirror check: B % N != 0 must also be rejected, or the server can pin the key the same way
```

`A % N != 0` catches every multiple of `N`: `0`, `N`, `2N`, `N*N`, all printed
as `True`. Run the same `A = N` attacker against that guard and it is refused
before any arithmetic happens.

The fourth and fifth lines are the part I had written as a loose check: any
`rejected...` string starts with `rejected`, so a test written
`startswith("rejected")` would have called the right guard proven even if the
guard had rejected for a different reason, `proof mismatch`. The run prints both
reasons next to the same `True` so you can see the test is blind, and the checks
compare the exact string instead.

Last line, the mirror: the client computes `S = (B - k*g^x)^(a+u*x)` and has the
same problem with `B`. A server that sends `B = 0` pins the client's key to zero
and can then impersonate anyone to that client. `B % N != 0` belongs in the
client too. That line is a printed claim, not a run (see the reader log).

### 8. The control that fails

```
$ sed 's/S_attacker = 0  /S_attacker = 1  /' solvers/s5c37.py > /tmp/s37_neg.py && python3 /tmp/s37_neg.py | grep -E "^FAIL|passed"
FAIL    : server K equals attacker K on both accounts
FAIL    : both logins accepted with no password
8 passed, 2 failed
```

Change one thing: the attacker types `1` instead of `0`. He is still a stranger
with no password, and he is now wrong, which is exactly what a good check should
notice. Two checks go red: his key no longer equals the server's, and the server
no longer accepts his proof. The retired check from step 4 would have stayed
green through this, because it only ever asked whether his key equalled his own
key.

### 9. The retired check, still green

```
$ python3 -c "from hashlib import sha256 as h; a, b = h(b'\x01').digest(), h(b'\x01').digest(); print('attacker key vs attacker key at any constant:', a == b)"

attacker key vs attacker key at any constant: True
```

That is the whole defect in one line of output: an equality between two values
produced by the same wrong constant is `True` no matter what the constant is.
It measures nothing about the server. Step 4's replacement compares the
attacker's key to the key the server derived for itself.

### 10. Run it twice

```
$ python3 solvers/s5c37.py > /tmp/a.txt; python3 solvers/s5c37.py > /tmp/b.txt; diff /tmp/a.txt /tmp/b.txt && echo identical
identical
```

Salts and the server's exponent are pinned, so both keys and both proofs must be
the same bytes on both runs. If you change `B_EXP`, every honest number moves and
these lines still agree.

## Why this break works, in one sentence

A server that accepts an `A` which is zero mod `N` hands out a secret that is
zero for every account on it, so one typed number replaces every password on the
machine at once.

## Exercise (optional)

Change the pinned `B_EXP` in the solver to any number you like and rerun steps 2,
3 and 5. The honest keys move, `B` moves, the verifiers do not, and the attack
lines do not either: `S = 0` and `K = H(0)` are the same 32 bytes. That is the
shape of a fixed point, and it is why the defence has to be a comparison and
never a stronger password.

Then try the guard in step 6 as `if A == 0 or A % N == 0` and watch which line
of step 6 changes. Nothing does. A guard with a redundant half is still a guard;
the point of the exercise is that the half you wrote from memory was the wrong
half, not the missing one.

## Reader log

**2026-11-17, no outside reader in this shape.** The question I would put to a
reader first, in one line: *at step 4, does the sentence about the retired check
give you enough to see why it was worthless, or do you need step 8 to believe
it?* If you stall somewhere else, that is the more useful fact and it goes here,
quoted.

Thin spots I know about, written down rather than guessed at:
- step 7's mirror line (`B % N != 0`) is printed by the solver and never
  exercised. No command shows a client falling for `B = 0`. That is a claim with
  no run behind it, in a file whose other claims all have one.
- the attack is one attacker and two accounts on one server. Nothing here
  measures a real deployment, and the pinned exponents are chosen, not searched.
