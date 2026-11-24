# Cryptopals Set 7, Challenge 51 — compression ratio side channel

**Status:** SOLVED, reproducible.

## What to do

Take about 40 minutes. A server takes your request, compresses it, encrypts the
result with AES-CTR and a fresh nonce, and hands you back the length of what it
produced. Every request carries the session cookie, and you never get to see a
byte of it.

Recover the cookie. No key, no decryption, no plaintext ever returned: the
length alone is enough, because the request is compressed *before* it is
encrypted, so anything you put in the body that already appears in the header
comes out cheaper.

Run one command per step and read its output line by line, or run
`python3 solvers/s7c51.py` once and read the same lines in one go. Step 2 is
the dead end, labelled as the wrong move on purpose: comparing ciphertexts.
Step 3 is the break, and it prints one line per recovered byte plus the number
you have to trust. Step 4 is the controls, because a guess that happens to be
short proves nothing on its own. The exercise at the end asks you to break the
server on purpose and watch the leak stop.

`pip install pycryptodome` first. That is the only thing to install.

`$` starts a command you type. Unmarked lines under it are the machine's
output. A `c`-tagged box is the target's source quoted. The picture is a
drawing.

The sentence to hold in your head: the ciphertext length is a fact about the
plaintext, and encryption does not hide lengths.

## What you have

- `solvers/s7c51.py` -- the oracle (request builder, zlib, AES-CTR), the
  recovery loop, the controls, and the numbers behind every claim it makes.
  Each step is also a function you can run alone (`s7c51.step3()`), so the box
  under it in this file is one command, not a slice of a longer log. This is
  what you run.
- `casefiles/cryptopals_s7c51_compression_ratio.md` -- this file. This is what
  you compare the run against.
- Python 3, a terminal, and `pycryptodome`. If "terminal" is the word that
  stopped you: [GLOSSARY.md](../GLOSSARY.md), entry **Terminal**.
- One glossary entry, if the words are new: **CTR / nonce**. You need it for
  step 2, where a fresh nonce is the reason comparing ciphertexts fails.
- `order_control()` in the same file. **For:** the exercise, which runs the
  recovery against the server with its two lines swapped and prints what the
  signal does then.

## In plain words

The server does two things in this order: squash the request, then encrypt it.
Squashing looks for bytes it has already seen and writes a short reference
instead. So the *repeated* part of the request is cheap and the *new* part is
expensive.

That is the whole attack. The cookie is already in the request. Put a guess in
the body that matches part of the cookie, and the compressor finds one more
repeat, so the squashed request is one byte smaller, so the ciphertext is one
byte smaller, and the server tells you the length.

```
   attacker                                server
   sees nothing but lengths                 holds the cookie

   POST / HTTP/1.1
   Cookie: sessionid=SECRET        <------------------ you cannot read this
   Content-Length: 34

   sessionid=SECRET + guess        <------------------ you can write this

            |
            v
        zlib.compress        guess matches -> one more back-reference
            |                                -> plaintext a byte shorter
            v
        AES-CTR(fresh nonce) -> ciphertext
            |
            v
   length only  <-------------------------------------- everything you get

   guess wrong: 109 bytes.  guess right: 108 bytes.  Repeat per position.
```

You are not reading the secret. You are watching how well it squashes, one byte
at a time, and the squash rate knows the secret.

## Steps

Each step is its own command, and each box below is what that command prints.
`python3 solvers/s7c51.py` runs all six in order; the total it prints at the end
is the last box here.

### 1. the oracle, and what one request costs

```
$ python3 -c "import sys;sys.path.insert(0,'solvers');import s7c51;s7c51.step1()"
[1] the oracle, and what one request costs
  ok   the secret is 24 bytes: 24
  request, empty body               106 bytes out
  same request, 100 x's added       111 bytes out
  ok   100 repeated bytes cost almost nothing: True
  they cost 5 bytes
  The header is redundant, so about 120 bytes of request leave as
  ~100. That ratio is the leak: anything you can make compress goes out
  cheaper, and you can watch the difference from outside.
```

Read the first two numbers together. 100 bytes of `x` added to the body cost 5
bytes of output. That is the ratio the whole attack lives on, and it is printed
so you can see the size of the lever before you pull it.

### 2. the wrong move: compare ciphertexts

```
$ python3 -c "import sys;sys.path.insert(0,'solvers');import s7c51;s7c51.step2()"
[2] the wrong move: compare ciphertexts
  ok   two ciphertexts of nearly the same request barely agree: True
  chance alone predicts 0.43 matching bytes over 109, and 7
  or more is about one run in three million. The count moves every run;
  the bound is what this case claims. (The line it moved to on the day
  this was written is in the notes below the box.)
  ok   the two compressed requests differ in 3 bytes: 3
  those 3 are the literal zlib codes for your byte and two Adler-32
  bytes at the tail, which is what one character of difference looks
  like after compression.
  ok   with one nonce for both, the ciphertexts agree in all but those 3: 106
  A is the one byte that differs in the plaintext. With a fresh nonce the
  two streams look unrelated from byte zero, so diffing them finds
  nothing. Repeat the nonce and the structure shows through instead.
  The nonce hides structure, and only while it is fresh. Length is not
  encrypted. That is the hole.
```

Two requests that differ by one character, and the outputs agree almost
nothing. If you were planning to diff ciphertexts to find where your guess
landed, that is this step: it does not work.

**The count moves every run, so the box prints the bound instead.** The bytes
that happen to match are chance: for unrelated streams over 109 bytes the
expected count is 0.43, so one pair matches 0, 1 or 2 times and the box above
would print a different number on your run than it did on mine. What repeats is
the distribution and the bound. Both are printed here, the first from a fixed
seed so that you and I get the same list:

```bash
$ python3 -c "import sys;sys.path.insert(0,'solvers');import s7c51;s7c51.tally()"
[2b] the moving count over 300 pairs, from a fixed seed
  seed 51, 300 pairs, 109 bytes compared
  0 matching bytes            197 pairs
  1 matching bytes            80 pairs
  2 matching bytes            19 pairs
  3 matching bytes            4 pairs
  max 3, bound 6, every pair inside the bound: True
```

The worst of the 300 seeded pairs matched 3 bytes, so the check's bound of 6
has room above it. Change the seed and those four counts move; the bound does
not, which is the difference between the number this case claims and the number
a run happens to print.

How much room is under the bound: 7 or more matches on one pair would take
about three million runs at 109 bytes.

```bash
$ python3 -c "
from math import comb
n, p = 109, 1/256
print('P(7 or more) =', 1 - sum(comb(n,k)*p**k*(1-p)**(n-k) for k in range(7)))"
```

```
P(7 or more) = 2.9190853900740166e-07
```

**The second reading is the one that repeats.** Two requests differing in one
character do not compress to plaintexts differing in one character: they differ
in 3 bytes, the literal zlib codes for your byte and two Adler-32 bytes at the
tail. Hand both requests the *same* nonce and the keystream cancels, so the
ciphertexts agree in 106 of the 109 bytes, and the 3 that move are exactly
those. Hand them fresh nonces and they agree no more often than chance. So the
fresh nonce is not hiding the length; it is hiding the structure, and it only
does that while it is fresh. `len()` is the thing that survives it.

### 3. the recovery, one position at a time

```
$ python3 -c "import sys;sys.path.insert(0,'solvers');import s7c51;s7c51.step3()"
[3] the recovery, one position at a time
  pos  guess  best  no-match  ties
    0      Z   108       109     1
    1      G   109       110     1
    2      9   109       110     1
    3      n   109       110     1
    4      Z   109       110     1
    5      2   109       110     1
    6      9   109       110     1
    7      l   109       110     1
    8      c   109       110     1
    9      y   109       110     1
   10      B   108       109     1
   11      0   109       110     1
   12      a   109       110     1
   13      G   109       110     1
   14      U   109       110     1
   15      g   109       110     1
   16      d   109       110     1
   17      2   109       110     1
   18      l   109       110     1
   19      z   109       110     1
   20      Z   108       109     1
   21      Q   109       110     1
   22      =   109       110     1
   23      =   109       110     1
  ok   recovered cookie equals the secret: b'ZG9nZ29lcyB0aGUgd2lzZQ=='
  ZG9nZ29lcyB0aGUgd2lzZQ==
  2200 oracle calls, one length each, no plaintext ever returned.
```

Four columns, and all four matter. `guess` is what won at that position, and
it is never printed until the position is decided. `best` is the shortest length
any candidate produced. `no-match` is the length for `\x00`, a byte that cannot
be in the cookie, so it is this position's "everything is wrong" baseline. And
`ties` is how many candidates shared the shortest length, which is the column
that keeps the result honest: a tie ends the run as `Refused` rather than picking
the friendlier letter.

The margins are one byte. That is thin enough that you should be suspicious, so
step 4 is the control, not a victory lap.

### 4. controls

```
$ python3 -c "import sys;sys.path.insert(0,'solvers');import s7c51;s7c51.step4()"
[4] controls
  ok   every position had exactly one shortest candidate: [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
  ok   and every winner beat the no-match byte, by at least 1 byte: True
  margin sizes seen: [1], over 24 positions
  One byte is a thin signal, so the tie rule is what makes it honest:
  a second candidate at the same length ends the run instead of one of
  them being picked.
  ok   reversed alphabet recovers the same cookie: b'ZG9nZ29lcyB0aGUgd2lzZQ=='
  ok   for the same number of calls: 2200
  ok   the same code recovers a different cookie: b'Yz9vTjJqS3dMcFhRbDV0UG4='
  Yz9vTjJqS3dMcFhRbDV0UG4=  (2200 calls)
```

Three separate things, because "the alphabet found it" and "the alphabet found
the right thing" are different claims:

- every position had exactly one shortest candidate, so no position was a coin
  flip dressed up as a result;
- the alphabet in reverse order recovers the same cookie with the same number
  of calls, so the answer does not depend on the order the guesses are tried;
- a different cookie falls to the same code, so the recovery is not the solver
  agreeing with a hard-coded string.

### 5. determinism

```
$ python3 -c "import sys;sys.path.insert(0,'solvers');import s7c51;s7c51.step5()"
[5] determinism
  ok   second run recovers the same cookie: b'ZG9nZ29lcyB0aGUgd2lzZQ=='
  ok   and spends the same number of calls: 2200
  ok   a fixed nonce makes the ciphertext reproducible: True
  cookie sha256 c82e6883508bc653
```

Two full runs recover the same 24 bytes and spend exactly the same number of
oracle calls. The recovered value hashes to `c82e6883508bc653`, so a second
party can compare that one line instead of the whole log. The nonce is random in
the attack, so the ciphertexts themselves are not reproducible by design; the
line that says a *fixed* nonce reproduces them exists to prove the oracle is
deterministic in its input, not that the attack needs it.

### 6. the floor

```
$ python3 -c "import sys;sys.path.insert(0,'solvers');import s7c51;s7c51.step6()"
[6] the floor
  Nobody decrypted anything. The channel is zlib's output length: a
  guess that matches the cookie is one more dictionary hit, so the
  compressed stream is a byte shorter, so the ciphertext is a byte
  shorter. That is enough to read a secret one byte at a time, which is
  why the standard advice is compress after encrypting, or not at all.
```

The last line of the whole run:

```
$ python3 solvers/s7c51.py | tail -1
14 passed, 0 failed
```

## One optional exercise

Guess first, before the command. The server squashes, then locks. Swap those
two lines so it locks first and squashes the ciphertext. Same cookie, same
length handed back, same attack loop. Does the recovery still find the cookie,
does it fail out loud, or does it quietly give you something useless? Write
your guess down, then run it.

```
$ python3 -c "import sys;sys.path.insert(0,'solvers');import s7c51;s7c51.order_control()"
exercise: swap the two lines of the server
  compress then encrypt      24 bytes   2200 calls  'ZG9nZ29lcyB0aGUgd2lzZQ=='
  encrypt then compress       0 bytes     88 calls  ''
  candidate lengths at position 0, 87 candidates each
  compress then encrypt       2 distinct, shortest 108, no-match 109
  encrypt then compress       1 distinct, shortest 124, no-match 124
  ok   the normal order recovers all 24 bytes: True
  ok   the swapped order returns 0 bytes: True
  ok   and no swapped candidate beats the no-match byte: True
```

Read the two `distinct` lines against each other. In the normal order the 87
candidate lengths split into 2 values, so there is something to watch. In the
swapped order all 87 come out at one length, 124, and the no-match byte is 124
too: not a single guess is detectably better than a byte that cannot possibly
be there. The loop notices that and stops at position 0, so you get an empty
cookie after 88 calls instead of an error.

That is the whole reason the server order is the vulnerability and not a
style choice. Compress after encrypting and the compressor is handed
ciphertext, which looks random, which squashes the same way no matter what you
sent. The leak exists because the squash happens while the cookie is still
readable.

The three `ok` lines belong to the exercise and are not part of the run's
`14 passed` total.

## What this does not prove

- It does not break AES, CTR mode, or the random nonce. The encryption is fine.
  The oracle hands you a length that it should have padded to a constant size,
  and a length is metadata about the plaintext.
- It says nothing about a server that compresses *after* encrypting, which
  squashes the ciphertext and leaks nothing this attack can use. The order is
  the vulnerability, and the exercise in `## One optional exercise` runs that
  server and prints the dead signal rather than asking you to take it on
  faith.
- It assumes the guess can be placed in a request body that reaches the
  compressor together with the secret. If the cookie were in a separate request,
  or the body were compressed alone and the header were not, this attack loses
  its lever.
- One byte per position is the margin the recovery runs on. This is a real
  measurement, not a comfortable one, which is why a tie refuses the position
  instead of choosing. The solver cannot silently guess wrong and keep going.
- The cookie is 24 characters of base64 in a request I built. Real browsers
  send more, with more header structure around the secret, which makes the
  attack easier, not harder.
- The oracle here is a function in one process, not a network service. Nothing
  about the break depends on the difference: it only ever asks for a length.

## Reader log

No outside read yet. If you got stuck, the line you read twice is the useful
thing to send, not a summary.
