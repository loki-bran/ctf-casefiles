# S5C37: SRP with a zero key. One number logs you in without a password

## What to do

Take about 25 minutes. You are the attacker, and you do not have the password,
the verifier, the salt guess or an account. Run one solver and check ten things
in its output yourself: that the server holds two real accounts with two
different stored verifiers, that the honest logins still work, that sending
`A = 0` makes the server and the attacker land on the *same* secret for both
accounts, that the key you get that way is byte-identical across accounts, that
you end up with a session and still no password, that a guard written as
`if A == 0` still lets you in, and that `A % N != 0` is what actually stops it.
Standard library only, nothing to install.

The sentence to hold in your head: **zero survives multiplication**, so any
secret computed as `something * A` is zero the moment `A` is.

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

## Reproduce this

Step 1. Run it.

```
python3 solvers/s5c37.py
```

Expected output, pasted from the run:

```
setup    : N = 2048 bits (RFC 3526 group 14), g = 2, H = SHA-256
setup    : 2 accounts, different passwords, different salts
setup    : eve@example.test   salt = 5f3a9c1e77b24d60  v = 2047 bits  password on disk: False
setup    : admin@example.test salt = 0b8d21f4c6ea7395  v = 2047 bits  password on disk: False
setup    : the two verifiers are different: True

honest   : eve@example.test   -> accepted
honest   : admin@example.test -> accepted

attack   : eve@example.test   A = 0 -> server S = 0, attacker S = 0, same: True
attack   : eve@example.test   no password, no verifier -> accepted
attack   : admin@example.test A = 0 -> server S = 0, attacker S = 0, same: True
attack   : admin@example.test no password, no verifier -> accepted
attack   : K is H(0) and identical on both accounts: True  K = 5341e6b2646979a70e57653007a1f310169421ec9bdd9f1a5648f75ade005af1
attack   : what he gets: a session. password recovered: False

wrong mv : guard written as "if A == 0: reject", the right idea in the wrong test
wrong mv : A = 0  -> rejected: A == 0
wrong mv : A = N  -> accepted (guard was A == 0, not A % N)
wrong mv : A = N as admin, with no password, is still S = 0

fix      : guard A % N != 0 catches 0: True  N: True  2N: True  N*N: True
fix      : with that guard, A = N  -> rejected: A mod N == 0
fix      : the client has the mirror check: B % N != 0 must also be rejected, or the server can pin the key the same way

ok      : two accounts, two verifiers
ok      : passwords not on the server
ok      : honest logins accepted
ok      : A = 0 gives S = 0 on both accounts
ok      : one key opens both accounts
ok      : both logins accepted with no password
ok      : attack yields a session, not the password
ok      : wrong guard (A == 0) admits A = N
ok      : correct guard rejects every multiple of N
ok      : correct guard blocks the attack

10 passed, 0 failed
```

The solver exits 0 when all ten `ok` lines hold. If you only read one line, read
`attack   : K is H(0) and identical on both accounts: True`.

Step 2. Check the control first. Both accounts log in honestly and get
`accepted`. Nothing is broken for people who own the password, and everything
after this is measured against that line. The two verifiers are different
numbers and neither contains the password text, so the server is doing the SRP
thing correctly. It has exactly one hole.

Step 3. Check the arithmetic that makes the hole work. The server's secret is
`S = (A * v^u)^b mod N`. Put `A = 0` into it and the whole product is zero
whatever `v`, `u` and `b` are. The solver prints the server's value and the
attacker's value side by side (`server S = 0, attacker S = 0, same: True`), and
the attacker's side is the literal `0` in the code, because he derived nothing.
That is the whole attack: one number typed in.

Step 4. Check that the key does not depend on the account. `K = H(0)` comes out
identical for `eve@example.test` and `admin@example.test`. Two different
passwords, two different salts, two different `v`, two different `B`, one
32-byte key. Any proof built from that key works, so a single forged handshake
opens every account on the same server.

Step 5. Check what the attack does *not* buy. `password recovered: False`. You
get a session as the user. You do not learn the password, and you cannot
recompute `v`, so you cannot repeat the trick against a server that has the
guard. It is a login, not a credential. Worth saying out loud, because "broken
SRP" gets written up as if the attacker walks off with the password, and he
does not.

Step 6. **The wrong move.** Put the guard in, and write it as `if A == 0:
reject`. That is the fix you write from memory, and it is the wrong test. It
catches the literal zero and waves through `A = N`, because `N mod N` is also
zero and the server's product is still zero. The solver prints both lines next
to each other: `A = 0` refused, `A = N` accepted, and after that,
`A = N as admin, with no password, is still S = 0`. A guard that stops the demo
and not the attack is the failure mode this step exists to show.

Step 7. Check the test that actually holds. `A % N != 0` catches every multiple
of `N`: `0`, `N`, `2N`, `N*N`, all printed as `True`. Run the same `A = N`
attacker against that guard and it is refused before any arithmetic happens.

Step 8. Check the mirror on the client side. The client computes
`S = (B - k*g^x)^(a+u*x)` and has the same problem with `B`: a server that sends
`B = 0` pins the client's key to zero and can then impersonate anyone to that
client. `B % N != 0` belongs in the client, and the solver's last `fix` line
says so instead of letting you assume the server guard covers both ends.

Step 9. Run it twice and compare.

```bash
python3 solvers/s5c37.py > /tmp/a.txt; python3 solvers/s5c37.py > /tmp/b.txt; diff /tmp/a.txt /tmp/b.txt && echo identical
```

Expected: `identical`, no diff lines. Salts and the server's exponent are
pinned, so both keys and both proofs must be the same bytes on both runs.

## Why this break works, in one sentence

An SRP server that accepts an `A` which is zero mod `N` hands out a secret that
is zero for every account on it, so one typed number replaces every password on
the machine at once.

## The exercise, if you want one

Change the pinned `B_EXP` and rerun. The honest keys move, `B` moves, both
proofs move, and the attack lines do not: `S = 0` and `K = H(0)` are the same
32 bytes. That is the shape of a fixed point, and it is why the defence has to
be a comparison and never a stronger password.
