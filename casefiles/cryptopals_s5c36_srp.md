# S5C36: a login where the password never crosses the wire, and the one comparison that keeps it honest

## What to do

A login server here keeps a number derived from the password, never the password
itself, and you have to end up holding the same session key it holds.

- Step 1 runs the whole solver once; steps 2 to 8 pull single claims back out of
  that one output with `grep`.
- Job: end up holding the exact session key the server holds, without the
  password ever travelling and without the server ever storing it.
- Check ten `ok` lines yourself instead of taking my word for them: the honest
  handshake agrees, one missing letter in the password kills it, the password is
  in neither the wire transcript nor the server's stored file, each guess costs
  one handshake, the offline route opens up once the group is small enough to take
  a discrete log in, a stolen verifier file *does* fall to a dictionary, and a
  server that forgets the `A mod N == 0` check lets an attacker in with no
  password.
- Step 7 is the wrong move labelled as one, and the two rejection strings are
  printed side by side with the loose test run on them, because a check that asks
  whether the answer starts with `rejected` proves nothing about the guard.
- Step 10 takes the zero apart by hand on `N = 23`, six rows, so "zero stays
  zero" is arithmetic and not a claim.
- Python 3, standard library only. No network, no data files, no install step.

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are the machine's output.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

Hold this one sentence: **zero survives multiplication**, so a server that never
checks `A mod N != 0` accepts a stranger who sends `A = 0` and the proof for
`H(0)`, for every password and every salt.

## What you have

- `solvers/s5c36.py` -- the client, the server, the wire, the attacker and the
  guard, in one file. This is what you run; it prints every number it claims.
- `casefiles/cryptopals_s5c36_srp.md` -- this file. This is what you compare the
  run against.
- `python3` -- standard library only. `hashlib` is the only import with a job
  beyond printing.
- A terminal, if that word is not obvious yet: [GLOSSARY.md](../GLOSSARY.md),
  entry **Terminal**. The words **salt**, **verifier**, **hash/digest** and
  **session key** are in there too, and this file uses all four. A word missing
  from there is a defect in this repo and I want to know which one.

## In plain words

You want to log in somewhere without handing over your password. So the server
does the arithmetic on the password once, at signup, and keeps the *result*
instead of the password. On every login, both sides run a dance with random
numbers and end up holding the same secret session key. Right password, both keys
match. Wrong password, they do not, and the server refuses.

The server is not being generous there. It is being careful: it never sees your
password, so it cannot leak what it never had. A stolen database is a list of
derived numbers, and each one costs the attacker a full dictionary run instead of
a copy-paste.

The attack on the *implementation* is small and mean. The server has to refuse a
value of `A` that is zero, because zero stays zero through all the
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

## Steps

### 1. Run the whole thing

Steps 2 to 8 pull single lines back out of this one output with `grep`, so each
claim can be compared on its own. Running it once here is the whole
install-and-run.

```
$ python3 solvers/s5c36.py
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

wire att.: offline test from A, B, s alone: needs b, so it is a discrete log, not a comparison (measured two lines down)
wire att.: posing as a client instead, 7 guesses take 7 handshakes, accepted on attempt #7
wire offl.: toy group p=23, 7 guesses, 22 exponents tried -> 7 (guess, b) pair(s) fit the transcript, 1 survive the session-key test [(4, 9)] (true pair (4, 9)), handshakes: 0
wire offl.: the same loop on the group above: b is 63 bits in this run (256 if random), so 9223372036854775808 exponents to try

verifier : stolen s and v, 7 candidates -> hit on guess #7 ('correct horse battery staple')

           That is the limit worth saying out loud: SRP protects the wire, not the server's disk.

wrong mv : attacker sends A = 0 and the proof for K = H(0): K = 5341e6b2646979a7..
wrong mv : guard off -> accepted
wrong mv : guard on  -> rejected: A mod N == 0

ok      : honest handshake agrees
ok      : honest handshake accepted
ok      : wrong password rejected, and for the right reason
ok      : password absent from wire
ok      : password absent from server
ok      : each guess costs one handshake
ok      : offline test closes in a group with a cheap discrete log
ok      : stolen verifier falls
ok      : guard off admits A=0
ok      : guard on rejects A=0, and names the guard

10 passed, 0 failed
```

Those are all thirty-three non-blank lines, in order, and step 9 prints that count
back at you. Nothing here is random: the salt and
both private exponents are pinned, so your numbers should be exactly these. If
they are not, something differs and the rest of the file is not about your run.

### 2. Check the honest baseline first

Everything after this is measured against it. Both sides start from the same salt
and the same shared arithmetic, `A = g^a mod N` goes one way, `B = k*v + g^b mod N`
comes back, and the client and server keys match byte for byte. `k` is not
arbitrary: it is `H(N | PAD(g))`, a hash of the group parameters, and both sides
must compute it identically or nothing later lines up.

```
$ python3 solvers/s5c36.py | grep -E "^honest"
honest   : Alice sends A = g^a mod N (2048 bits)
honest   : server sends B = k*v + g^b mod N (2048 bits)
honest   : client K == server K: True
honest   : session key K = 959afbcad347b13dd1aa972c1f5df6e0827c0b62746a4452bfec62506575a53b
honest   : Alice's proof M1 = 08f46ad452d10636c7247d2e88499176c480762d91fd5fb4651e69df79f76527
honest   : server says: accepted
```

### 3. One letter off, and the reason the server gives

The client recomputes the same arithmetic with `correct horse battery stapl` and
the two keys no longer match, so the server's proof check fails. Note what did
*not* happen: the server did not compare a password. It compared a proof of a
key. That is the whole point of the dance, and it is why a wrong guess is a
failed handshake rather than a rejected string.

```
$ python3 solvers/s5c36.py | grep -E "^wrong pw"
wrong pw : Alice recomputes K with one letter missing: same key as before: False
wrong pw : server says: rejected: proof mismatch
```

### 4. What actually travelled on the wire

Four values: the username, the salt, and two 256-byte public numbers. The
password string does not appear in any of them. The salt does, in plain view, and
that is fine: a salt is not a secret, it is what stops one dictionary from
cracking ten thousand accounts at once.

```
$ python3 solvers/s5c36.py | grep -E "^wire  "
wire     : 4 values, 537 bytes; password appears in it: False
wire     : salt is sent in the clear (it is a salt, not a secret), and is useless without the password
```

### 5. What a guess costs

Handed `A`, `B` and `s` and nothing else, an attacker cannot close out a guess
offline in a group this size, because the client's formula raises to the power
`(a + u*x)` and `a` never left the client. That sentence used to be a *reason*
printed as a claim. It is now a measurement, and the measurement is more careful than the claim was: an offline
test has to recover the server's exponent `b` from `B = k*v + g^b`, which is a
discrete log. Take a group small enough that a discrete log is a loop.

```
$ python3 solvers/s5c36.py | grep -E "^wire att|^wire offl"
wire att.: offline test from A, B, s alone: needs b, so it is a discrete log, not a comparison (measured two lines down)
wire att.: posing as a client instead, 7 guesses take 7 handshakes, accepted on attempt #7
wire offl.: toy group p=23, 7 guesses, 22 exponents tried -> 7 (guess, b) pair(s) fit the transcript, 1 survive the session-key test [(4, 9)] (true pair (4, 9)), handshakes: 0
wire offl.: the same loop on the group above: b is 63 bits in this run (256 if random), so 9223372036854775808 exponents to try
```

Two things that line prints that the old sentence hid. First, in `p = 23` the
guess does come out with zero handshakes, so "no comparison exists" was false as
written; the honest claim is about the size of the group, not about the protocol.
Second, seven `(guess, b)` pairs fit the same transcript and only one survives the
session-key test, because in a group that small the arithmetic is many-to-one.
The offline route only becomes worthless when the loop is `2^63` to `2^256`
iterations long, which is where the real handshake lives. Every guess sent
instead costs one handshake, one per attempt, and the solver counts seven
candidates costing seven handshakes.

That cost is why rate limiting is the defence that matters here, and why the wall
this protocol builds is about *how many times* you get to guess rather than about
whether you can.

### 6. The honest limit, because a case file that only lists wins is a brochure

Steal the server's stored `(salt, v)` and the dictionary works: the solver tries
seven candidates against `v` and lands on guess #7. So SRP protects the wire and
protects the password on the server's disk in the weak sense that the disk does
not hold the password, but a stolen verifier file is still a crackable file. That
is the same trade any password-hashed login makes, and the mitigation is the
same: make the guess expensive (a password worth guessing, or a slow KDF wrapped
around it).

```
$ python3 solvers/s5c36.py | grep -E "^verifier"
verifier : stolen s and v, 7 candidates -> hit on guess #7 ('correct horse battery staple')
```

### 7. The wrong move, named as a step

Build the server without the `A mod N == 0` check and send `A = 0`. Look at what
the server computes: `S = (0 * v^u)^b mod N = 0`, for every password, every salt,
every session. The attacker does not need the password. He computes `H(0)` on his
own machine, sends the matching proof, and the server accepts him. Then the same
attacker against a server that has the check: `A mod N == 0` is refused before
any arithmetic happens.

```
$ python3 solvers/s5c36.py | grep -E "^wrong mv"
wrong mv : attacker sends A = 0 and the proof for K = H(0): K = 5341e6b2646979a7..
wrong mv : guard off -> accepted
wrong mv : guard on  -> rejected: A mod N == 0
```

The two rejection strings are the whole defence, and they are one comparison
apart from each other. So the comparison is worth doing exactly, not loosely.

### 8. Why "rejected" is not enough to check

The solver used to assert that the guard rejected by asking whether the answer
*started with* `rejected`. A proof mismatch answers `rejected: proof mismatch`, so
that check would pass with the guard deleted, as long as something else refused
the attacker. It cannot tell the two rejections apart. Here both reasons are
printed side by side, with the loose test run on them:

```
$ python3 -c "
import sys; sys.path.insert(0, 'solvers')
import s5c36 as m
v = m.verifier(m.USER, m.PW, m.SALT)
A = pow(m.g, m.A_EXP, m.N); B = m.server_B(abs(m.B_EXP), v)
badK = m.K_of(m.client_S(B, m.A_EXP, b'wrong password', m.SALT))
one = m.server_verdict(A, B, m.M1_of(A, B, badK), v)
two = m.server_verdict(0, B, m.M1_of(0, B, m.K_of(0)), v)
for s in (one, two):
    print(f'{s:28s} startswith(rejected): {s.startswith(\"rejected\")}')
"
rejected: proof mismatch     startswith(rejected): True
rejected: A mod N == 0       startswith(rejected): True
```

Both are `True`, so that check proved nothing about the guard. The solver now
compares each one against the exact string, and `ok : guard on rejects A=0, and
names the guard` goes red if the reason changes. A check that any failure
satisfies is not a check.

### 9. Exit code: every claim in one number

The solver returns `0` only if every one of the ten printed claims passed its own
check.

```
$ python3 solvers/s5c36.py > /dev/null; echo "exit: $?"
exit: 0
```

A `1` would mean at least one printed claim was false while still being printed.
That is the failure mode this repo exists to catch, so the exit code is the one
line worth checking on any run. The second command is the count that the word
"thirty-three" in step 1 came from, so it is a number the file computes rather than one
I typed.

```
$ python3 solvers/s5c36.py | grep -c .
33
```

### 10. The zero, worked by hand on small numbers

Do not take "zero stays zero" from the big run. Take it apart on `N = 23`,
`v = 7`, for two salts-as-exponents `u` and three server exponents `b`:

```
$ python3 -c "
N, v = 23, 7
for u in (2, 9):
    for b in (1, 5, 15):
        z = pow((0 * pow(v, u, N)) % N, b, N)
        o = pow((1 * pow(v, u, N)) % N, b, N)
        print(f'u={u} b={b:2d}  A=0 -> S={z:2d}   A=1 -> S={o:2d}')
print('guard: 0 % N =', 0 % N, ' 1 % N =', 1 % N)
"
u=2 b= 1  A=0 -> S= 0   A=1 -> S= 3
u=2 b= 5  A=0 -> S= 0   A=1 -> S=13
u=2 b=15  A=0 -> S= 0   A=1 -> S=12
u=9 b= 1  A=0 -> S= 0   A=1 -> S=15
u=9 b= 5  A=0 -> S= 0   A=1 -> S= 7
u=9 b=15  A=0 -> S= 0   A=1 -> S=21
guard: 0 % N = 0  1 % N = 1
```

Read the `A=0` column: six rows, six zeros, no dependence on `u`, `b` or `v`.
That is why the attacker's own `H(0)` matches the server's. Read the `A=1`
column: it moves, so `1` is not the same free entry, which is why the guard that
only tests for zero does not catch it (see the exercise). The last line is the
guard itself: it fires on `0` and stays quiet on `1`.

### 11. Run it twice

The published numbers are only a check if they come out the same way each time.

```
$ python3 -c "
import subprocess, hashlib
a, b = (subprocess.run(['python3','solvers/s5c36.py'], capture_output=True).stdout for _ in range(2))
print('two runs identical:', a == b)
print('run sha256:', hashlib.sha256(a).hexdigest()[:32])"
two runs identical: True
run sha256: 032cad2d7c70fc24a9e1875d6d985ef2
```

`run sha256` is the fingerprint of the whole run, so a different line anywhere
would show up as a different number here.

## Why this break works, in one sentence

SRP is safe right up until the implementation forgets that zero is a fixed point
of multiplication, at which point the attacker stops needing the password and
starts needing only the server's willingness to accept a zero.

## Exercise (optional)

Change `A_EXP` and `B_EXP` in the solver to any numbers you like, run it again,
and check that the honest handshake still agrees and that the session key
changed. Then set `A_EXP = 0` and run it.

Watch what the guard does there: it does *not* fire. `A = g^0 mod N` is `1`, and
`1 mod N` is not `0`, so the handshake proceeds and agrees. The client's public
value is the constant `1`, which tells anyone watching that the client's exponent
is degenerate, and the guard in step 7 catches `0` and misses this. Step 10's
`A=1` column is the arithmetic of that miss.

So the honest close: `A mod N != 0` is the check that stops the attack in this
file. It is not the whole family. A real implementation reasons about which
public values are degenerate for the group in front of it, `0` and `1` both, and
that gap is exactly where the next challenge starts.

## Reader log

**2026-12-28, the thin line is now a count, and the claim it carried was wrong.**
Step 5's *no comparison exists* is gone; it was a reason printed as a claim and it
was false as written. `p = 23` now shows a guess closed out offline in 22
exponent tries with zero handshakes, and the real group shows the same loop at
`2^63` exponents. The toy run also prints the thing the old sentence never said:
seven `(guess, b)` pairs fit one transcript and only the session-key test picks
the true one. Still no outside reader; the question for one is whether the two
new `wire offl.` lines read as a measurement or as more of my word.

**2026-11-28, opener rebuilt; still no outside reader.** Until this morning
`## What to do` was 183 words of unbroken paragraphs with zero bullets, the worst
opener left in the repo by the gate's own count. It now opens with ten bullets
in 303 words, and nothing behind the opener moved: no fence and no `$ ` line in
this file changed, so every box below still runs the same command it ran before.
The thin thing named at 11-17 was still thin on that day: step 5's *no comparison
exists* was a reason printed as a claim, with step 10 the only arithmetic behind
it. That line was the next real work here and is closed on 2026-12-28 (entry
above), where the claim turned out to be wrong as written.

**2026-11-17, no outside reader yet, current shape.** The question I would hand a reader
first, in one line: *at step 5, does the line about "no comparison exists" read
as something you could check, or as my word?* If a reader stalls somewhere else,
that fact is more useful and goes here, quoted.

Two things I already know are thin, written down instead of fixed by guessing:
step 5's offline line is a reason printed as a claim (step 10 is the only
arithmetic behind it), and this file has no outside read at all yet. The rest of
the file is a transcription of a run, not a memory of one.