# S6C44: a real DSA signature file, and the one nonce used three times

## What to do

Take about 25 minutes. You are handed a file of eleven DSA signatures made by
one key, plus the public key. Some of them reused a nonce. Find them, recover
the private key, and prove it by hashing it and comparing against the number the
challenge page prints.

Run one solver and read it in order. Step 1 is the file and the tell, one line
of output you can eyeball. Step 2 is the wrong move, labelled as one, and it is
the mistake that looks like it worked. Step 3 is the break. Steps 4 to 6 are the
proof: a published hash, a new signature the published key accepts, and a second
run.

Standard library only. Nothing to install. Runs in under a second. Needs
`data/44.txt`, which is committed.

The sentence to hold in your head: `r` depends on the nonce and nothing else, so
two signatures with the same `r` reused the nonce, and two signatures without
the same `r` have nothing to say about each other no matter how identical their
messages look.

## What you have

- `solvers/s6c44.py` -- loads the real file, groups the signatures, recovers the
  key, and checks it against the published public key and the published hash.
  This is what you run.
- `data/44.txt` -- eleven records, four lines each: `msg`, `s`, `r`, `m`. `m` is
  the SHA-1 of the message *including the trailing space*. This is the artifact.
- `casefiles/cryptopals_s6c44_dsa_real_file.md` -- this file. This is what you
  compare the run against.
- Python 3 and a terminal. If "terminal" is the word that stopped you:
  [GLOSSARY.md](../GLOSSARY.md), entry **Terminal**.
- Four glossary entries, if any of these are new: **DSA**, **Nonce (in signing)**,
  **Modular inverse**, **Generator (g), order, and a group**.

## In plain words

A DSA signature is two numbers, `r` and `s`. `r` is built from a secret random
number `k` that should be fresh for every signature:

```
   r = (g^k mod p) mod q
   s = k^-1 * (H(m) + x*r)   mod q
```

`r` depends on `k` alone. So if two records in the file carry the same `r`, the
signer used the same `k` twice, and you can see that without any arithmetic.
Once you have that pair, subtract the two `s` equations and the private key `x`
cancels out, leaving an expression for `k`, then for `x`.

```
   the signer (broke one rule)          you (file + public key only)

   k reused                             group by r -> collisions
   r = (g^k mod p) mod q                k = (m1 - m2) * (s1 - s2)^-1 mod q
   s1 = k^-1 (m1 + x r)                 x = (s1*k - m1) * r^-1       mod q
   s2 = k^-1 (m2 + x r)                   |
     |                                    +-> sha1(x) == page's hash
     v                                    +-> sign anything, verify under y
   publishes (r,s1) (r,s2) and y
```

Two modular inverses. No search, no factoring, no key file.

The wrong move in step 2 is the interesting one. Two records in this file have
the *same message* and *different* `r`. They look like a pair. The formula runs
on them without an error. What it hands back is `k = 0`, because `m1 - m2` is
zero, and a key derived from that verifies nothing.

## Steps

Each step is a heading in the solver's output. Run:

```
python3 solvers/s6c44.py
```

**[1] the file, and the tell**

```
[1] the file, and the tell
  ok   records loaded: True
  ok   distinct r values: True
  ok   r values used more than once: True
  r  01105520928110492191417703162650245113664610474875
     Listen for me, you better listen for me now.   s=1267396447369736888040262262183731677867615804316
     Pure black people mon is all I mon know.       s=1021643638653719618255840562522049391608552714967
```

Eleven records, eight distinct `r` values, and
three `r` values that appear twice. Three separate nonce reuses by one signer.
Sort by `r` before you do anything else; that grouping is the whole recon.

Note the third column: the two records under the first `r` are different
messages. Good. That is the shape you want.

**[2] the wrong move: group by message instead of by r**

```
  ok   messages that appear twice: True
  ok   same-message pair has different r: True
  ok   the formula returns k = 0, which no honest signer can use: True
  ok   but that k does not reproduce either r: True
  ok   and g^x mod p is not the published y: True
```

Two records both open `Listen for me, you better listen for me now.` and it is
tempting to treat them as a pair. Do the subtraction: `m1 - m2` is zero, so
`k = 0 mod q`, and `k = 0` is not a nonce anyone signed with. The derived key
fails both tests.

This is the step worth spending time on, because nothing crashes. A wrong pair
in DSA's subtraction does not raise an exception. It gives you a number. The
only thing separating a real break from a bogus one is checking `g^k mod p`
against `r` and `g^x mod p` against `y`. If you skip those two checks you ship a
wrong answer with a straight face.

**[3] the break: two inverses per colliding pair**

```
[3] the break: two inverses per colliding pair
  ok   r=110552092811... recovered k reproduces r: True
  ok   r=110552092811... and x reproduces the published y: True
  ok   r=512419620161... recovered k reproduces r: True
  ok   r=512419620161... and x reproduces the published y: True
  ok   r=228998983350... recovered k reproduces r: True
  ok   r=228998983350... and x reproduces the published y: True
```

Six checks, three pairs, all six true. Note that the same two formulas ran on
the bad pair in step 2 and returned numbers; here they return *the* numbers. The
difference is not the code, it is which pair you fed it.

Everything is mod `q`. `s2` is usually bigger than `s1` in this file and the
subtraction is fine as long as it is done mod `q`. That is the hour the challenge
page warns about.

**[4] one key from three independent collisions**

```
  ok   all colliding pairs give the same x: True
  ok   every pair verified against y: True
  x      f1b733db159c66bce071d21e044a48b0e4c1665a
  ok   sha1 of x as hex matches the challenge page: True
  page said  ca8f6f7c66fa362d40760d135b763eb8527d3d52
```

Three independent recoveries landing on one 160-bit number is not something a
wrong formula does. The published hash confirms it, and this is a check you did
not author: the page prints `ca8f...` and my hex has to hash to it.

**[5] proof: sign something myself with x, verify against published y**

```
  ok   my signature verifies under the published y: True
  sig r 186f0878cb7e137d8d4629e554f7e89ee7062809
      s 65afc17594eb4a395ec19c1c7a20ee1c4dcf3a80
```

A hash match proves I found a preimage, not that I found the key. This proves
the key: a signature over `loki was here`, a message the original signer never
saw, verified with `y` and nothing else.

**[6] determinism**

```
  ok   second recovery is the same integers: True
  x sha256 728cc9a666411e73
```

Same file, same integers, same hash. This case has no randomness in it at all,
so a second run costs nothing and should cost nothing.

## Reproduce this

```
  ok   records loaded: True
  ok   distinct r values: True
  ok   r values used more than once: True
  ok   messages that appear twice: True
  ok   same-message pair has different r: True
  ok   the formula returns k = 0, which no honest signer can use: True
  ok   but that k does not reproduce either r: True
  ok   and g^x mod p is not the published y: True
  ok   r=110552092811... recovered k reproduces r: True
  ok   r=110552092811... and x reproduces the published y: True
  ok   r=512419620161... recovered k reproduces r: True
  ok   r=512419620161... and x reproduces the published y: True
  ok   r=228998983350... recovered k reproduces r: True
  ok   r=228998983350... and x reproduces the published y: True
  ok   all colliding pairs give the same x: True
  ok   every pair verified against y: True
  ok   sha1 of x as hex matches the challenge page: True
  ok   my signature verifies under the published y: True
  ok   second recovery is the same integers: True
19 passed, 0 failed
```

## What this does not prove

- It does not break DSA. With a fresh `k` per signature the same two formulas
  return nothing usable, and step 2 is a live demonstration of that on a real
  pair from this very file.
- It says nothing about how the signer's nonce repeated. This is the consequence
  after the failure, not the failure itself. In the wild it is a broken RNG, a
  forked process inheriting state, or a nonce derived from the key but not the
  message.
- The file is from a Cryptopals corpus, so the messages are lyrics, and the
  signature set was built to be breakable. Nobody's live key is in here.
- A stronger real-world proof would be signing a message the key holder denies
  signing. Step 5 is the arithmetic version of that inside one process.
- The domain parameters are 1024-bit `p` and 160-bit `q`. The arithmetic does not
  change at 2048 and 256; only the numbers get longer.

## Reader log

No outside read yet. If you got stuck, send me the line you read twice, not a
summary. The question I want back from a cold reader: where did the recovery
stop being something you could check yourself and become something you had to
take on my word?
