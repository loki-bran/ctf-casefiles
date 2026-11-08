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

Run one solver and read its output line by line. Step 2 is the dead end,
labelled as the wrong move on purpose: comparing ciphertexts. Step 3 is the
break, and it prints one line per recovered byte plus the number you have to
trust. Step 4 is the controls, because a guess that happens to be short proves
nothing on its own.

`pip install pycryptodome` first. That is the only thing to install.

The sentence to hold in your head: the ciphertext length is a fact about the
plaintext, and encryption does not hide lengths.

## What you have

- `solvers/s7c51.py` -- the oracle (request builder, zlib, AES-CTR), the
  recovery loop, the controls, and the numbers behind every claim it makes.
  This is what you run.
- `casefiles/cryptopals_s7c51_compression_ratio.md` -- this file. This is what
  you compare the run against.
- Python 3, a terminal, and `pycryptodome`. If "terminal" is the word that
  stopped you: [GLOSSARY.md](../GLOSSARY.md), entry **Terminal**.
- One glossary entry, if the words are new: **CTR / nonce**. You need it for
  step 2, where a fresh nonce is the reason comparing ciphertexts fails.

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

Each step is a heading in the solver's output. Run:

```
python3 solvers/s7c51.py
```

**[1] the oracle, and what one request costs**

```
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

**[2] the wrong move: compare ciphertexts**

```
  ok   two ciphertexts of nearly the same request barely agree: True
  they agree in 0 of 109 bytes, chance alone predicts 0.43
  and 7 or more is about one run in three million. The count moves
  every run; the bound is what this case claims.
  A is the one byte that differs in the plaintext, and the two streams
  look unrelated from byte zero. The nonce is fresh per request, so the
  keystream is fresh per request, and comparing ciphertexts tells you
  nothing about the plaintext. Length is not encrypted. That is the hole.
```

Two requests that differ by one character, and the outputs agree almost
nothing. If you were planning to diff ciphertexts to find where your guess
landed, that is this step: it does not work, and the reason is the fresh nonce.
`len()` is the only thing that survives.

**Your number will not be 0.** The bytes that happen to match are chance, so
the count in that line is 0, 1, 2 or 3 depending on the run. Over 300 pairs
this solver printed 0 two hundred and eleven times, 1 sixty-nine times, 2
seventeen, 3 twice, 4 once. The check passes on 6 or fewer, which under
Binomial(109, 1/256) means 7 or more would take about three million runs. Read
the line as a bound, not as the result this case promises:

```bash
python3 -c "
from math import comb
n, p = 109, 1/256
print('P(7 or more) =', 1 - sum(comb(n,k)*p**k*(1-p)**(n-k) for k in range(7)))"
```

```
P(7 or more) = 2.9190853900740166e-07
```

**[3] the recovery, one position at a time**

```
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

**[4] controls**

```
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

**[5] determinism**

```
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

**[6] the floor**

```
  Nobody decrypted anything. The channel is zlib's output length: a
  guess that matches the cookie is one more dictionary hit, so the
  compressed stream is a byte shorter, so the ciphertext is a byte
  shorter. That is enough to read a secret one byte at a time, which is
  why the standard advice is compress after encrypting, or not at all.
```

## Reproduce this

```
  ok   recovered cookie equals the secret: b'ZG9nZ29lcyB0aGUgd2lzZQ=='
  ok   every position had exactly one shortest candidate: [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
  ok   reversed alphabet recovers the same cookie: b'ZG9nZ29lcyB0aGUgd2lzZQ=='
  ok   the same code recovers a different cookie: b'Yz9vTjJqS3dMcFhRbDV0UG4='
  cookie sha256 c82e6883508bc653
```

and the last line:

```
12 passed, 0 failed
```

## What this does not prove

- It does not break AES, CTR mode, or the random nonce. The encryption is fine.
  The oracle hands you a length that it should have padded to a constant size,
  and a length is metadata about the plaintext.
- It says nothing about a server that compresses *after* encrypting, which
  squashes the ciphertext and leaks nothing this attack can use. The order is
  the vulnerability.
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
