# S6C42: forge a signature for "hi mom" with no private key

## What to do

Take about 30 minutes. A server verifies RSA signatures with e = 3, and its
verifier was written lazily: it recovers the block by cubing the signature and
then only looks at the front of it. Produce a signature for the string
`hi mom` that this verifier accepts, and that a correct verifier rejects, with
no private key at all.

Run one solver and read its output line by line. Step 2 is the dead end,
labelled as the wrong move on purpose. Step 3 is the interesting one and it is
not the forgery yet: it measures how much room a forgery needs, and it shows
that the textbook shape (1024-bit, SHA-256, a full 8-byte ff run) does not fit.
Step 4 is the break. Step 6 is the controls, because a verifier that accepts
everything proves nothing.

Standard library only. Nothing to install.

The sentence to hold in your head: the verifier is not checking whether the
padding reaches the end of the block, so a block whose header is right and
whose tail is garbage counts as valid. And you can make such a block without a
key, because cubing is cheap to undo approximately.

## What you have

- `solvers/s6c42.py` -- two keys rebuilt from seeds on every run, two verifiers
  (one lax, one strict), the cube-root forgery, and a printed measurement of the
  room each configuration gives you. Every number it claims, it prints. This is
  what you run.
- `casefiles/cryptopals_s6c42_rsa_e3_forgery.md` -- this file. This is what you
  compare the run against.
- Python 3 and a terminal. If "terminal" is the word that stopped you:
  [GLOSSARY.md](../GLOSSARY.md), entry **Terminal**.
- Four glossary entries, if any of these are new: **RSA**, **Modulus**,
  **Signature**, **Hash**.

## In plain words

In RSA, verifying a signature is "cube this number and keep the remainder".
With e = 3 a verifier does `m = s^3 mod n` and then reads `m` as a padded
structure: `00 01 FF.. 00 <what hash this is> <the hash>`.

A lazy verifier checks that the structure starts correctly and reads the hash,
and never checks how long the `FF` run is or what sits after the hash. So
anything whose cube starts with that pattern passes.

To make one: build the block you want, then take its integer cube root and hand
back the root. Cubing the root returns something just under your block: the
header lands exactly, and the tail is whatever the rounding left behind. No key
involved, and the cube does not even wrap the modulus.

```
   attacker                                  lax verifier
   has n, e=3 only                           has n, e=3

   body = 00 01 FF*8 00 DigestInfo HASH
   T    = body << (8*tail)      tail = 194
   s    = ceil(T^(1/3))                       m = s^3 mod n
   send s  -------------------------------->  reads 00 01, FF*8, 00,
                                              DigestInfo, HASH  -> accept
                                              (never looks at the tail)

   s^3 = T - (a small error). The error sits below the body,
   so the body comes back intact and the tail is garbage.
```

`ceil` and not `floor`. Step 4 prints both roundings on the same block, because
this is the one decision in the whole file where a habit costs you the break:
flooring puts the error region *inside* the body's last byte, and that byte is
the last byte of the hash.

## Steps

Each step is a heading in the solver's output. Run:

```
python3 solvers/s6c42.py
```

**[1] the key, and the two verifiers**

```
  ok   n is 1024 bits: 1024
  ok   e = 3: 3
  ok   a genuine sha256 signature passes the strict verifier: True
  ok   and the lax one: True
  block 128 bytes, starts 0001ffff, 8+ ff bytes required
```

A real signature passes both verifiers, so neither of them is broken at the
start. The lax one differs from the strict one in exactly one place: after
reading the DigestInfo and the hash it stops, and it takes the `FF` run on
trust instead of measuring it against the block boundary.

**[2] the wrong move: sign something**

```
  ok   forging from (n, e) alone gives the same integer as with the full key: True
  You cannot sign: no d, and factoring 1024 bits is not the attack here.
```

If your instinct is "forge a signature by computing a hash and then need the
key", stop. There is no key, and factoring is not involved. The attack never
asks the key anything. It builds the block it wants and inverts the cube. That
last line is the whole file: the two calls return the same integer because
`forge` never reads `d`.

**[3] the geometry: how much room a forgery needs**

```
  ok   1024-bit sha256 body 62 bytes tail 66 needs 86: False
  ok   1024-bit sha1   body 46 bytes tail 82 needs 86: False
  ok   2048-bit sha256 body 62 bytes tail 194 needs 171: True
```

This is the step worth slowing down on, and it is where the folklore I expected
to hold did not. The writeup everyone quotes says "forge a 1024-bit signature".
The error in `s^3 - T` is smaller than `3*s^2`, which is about two thirds of the
block, so the body has to fit in the top third: for 128 bytes, 86 bytes of tail
are required and only 43 bytes remain for the body. A SHA-256 DigestInfo plus
hash is already 51 bytes before you spend one byte on `00 01`, the `FF` run or
the `00` separator. So the 1024-bit SHA-256 shape cannot close, at any `FF`
count. SHA-1 does not rescue it either: 82 bytes of tail against 86 needed.

Read those three lines as measurements, not opinions. They are computed from the
byte counts, and the run refuses to proceed on a configuration that does not
fit.

**[4] the forgery that fits: 2048-bit, sha256, 8 ff**

```
  ok   the forged signature is not a genuine one: False
  ok   the cube does not wrap the modulus: True
  ok   lax verifier ACCEPTS the forgery: True
  ok   strict verifier REJECTS it: False
  body 62 bytes, 194 bytes of garbage under it, sig 678 bits
  No d involved. An integer cube root and a ceiling.
  ok   ceiling root: the cube keeps the body down to its last byte: True
  ok   floor root: the cube does not: False
  body  ends f1b5a944
  ceil  ends f1b5a944   (error sits below the body)
  floor ends f1b5a943   (error has grown into the body's last byte)
```

That is the break. 62 bytes of body, 194 bytes of tail the verifier never
reads, and a 678-bit integer that the lax verifier accepts as a signature of
`hi mom`. The forged signature is not the genuine one (first line), and it is
not even the right size for the modulus, which is fine: a verifier that never
checks the tail cannot notice that the top of the block is a short padding run.

The last five lines are why this is a cube root and a ceiling and not a cube
root. Same target, same block, two roundings: the ceiling leaves the error
below the body, the floor pushes it up into the body's last byte and you lose
`44` to `43`. One byte, and the hash is wrong, so nothing verifies. If you took
the floor out of habit and got a mismatch, that is the reason and it is printed
rather than asserted.

**[5] why the strict verifier rejects it**

```
  ok   recovered block equals the forged body down to its last byte: True
  ok   first differing byte is past the body (byte 62 of 256): True
```

Cubing the forgery gives back the body, byte for byte, for all 62 of its bytes.
Then it diverges at byte 62. The canonical block is 256 bytes long because the
real encoding spends about 194 `FF` bytes; this one spends 8 and fills the rest
with rounding garbage. That single difference is the entire vulnerability.

**[6] controls: the verifiers are not simply broken**

```
  ok   a genuine signature of the message still passes strict: True
  ok   a signature for 'hi dad' is rejected by lax (message binding holds): False
  ok   a 1-ff forgery is rejected when the verifier demands 8: False
```

The lax verifier is not a rubber stamp. It still binds the hash to the message,
and it still enforces a minimum `FF` count. It fails at exactly one place: it
never checks that the `FF` run reaches the block boundary. Without these three
lines, "lax accepts my forgery" would mean "lax accepts everything", which is
not a break.

**[7] determinism**

```
  ok   second keygen gives the same n: True
  ok   second forgery is the same integer: True
  sig sha256 8183086a9a223279
```

Same seeds, same keys, same integer, same hash. Two runs are byte-identical:
a break you cannot repeat is a story, not a break.

## Reproduce this

```
  ok   lax verifier ACCEPTS the forgery: True
  ok   strict verifier REJECTS it: False
  sig sha256 8183086a9a223279
```

and the last line:

```
21 passed, 0 failed
```

## What this does not prove

- It does not break RSA. Every honest signature still verifies and every wrong
  message is still rejected by both verifiers. What is broken is a verifier
  that reads the front of the block and trusts the rest.
- It says nothing about PKCS#1 v1.5 in general. A verifier that rebuilds the
  canonical block and compares all of it, as step 4's strict verifier does,
  rejects this forgery without any extra work.
- The 1024-bit figure in most writeups is not wrong about the attack, it is
  wrong about the shoe size. This case measures the room the attack needs; at
  1024 bits with SHA-256 there is not enough, and the run says so instead of
  quietly shrinking the `FF` run until the numbers pass.
- The keys are derived from seed strings so your run and mine print the same
  numbers. A real keygen draws its primes from the operating system's random
  source.
- Both verifiers are functions in one process, not network services. Nothing
  about the break depends on that, and nothing here exercises the network part.

## Reader log

**2026-11-01, Lazarro Dragomir (agent, cold read, reported in his own words).**
Opened this file blind from the title. Two findings, both his:

1. **Stall: the rounding.** He took the floor root, got a hash mismatch, and had
to work out why himself: `sha1("hi mom")` ends in `b6`, his cube ended in `b5`,
"floor cube root, its rounding error eats the last hash byte every time." The
file said "ceil and not floor" in one line under the diagram and never showed
the two cubes side by side. Fixed in step 4: both roundings are now printed on
the real block, and the line that a reader reached for by habit is the one that
is labelled as wrong.
2. **The title did half the work.** The heading named the attack
(`Bleichenbacher e=3`), so he knew what to look for before the file opened; he
says plainly he would not have named the fix from the file alone. The heading
now states the situation and the goal, not the name of the attack.

Honest about the size of that fix: `README.md` row 24 still says
"Bleichenbacher e=3", because that table is a contents page and a reader
choosing what to open needs to know what is inside. So the leak is narrowed, not
closed. If you are reading this to learn the attack cold, skip the table and
open the file.

His own run landed a 337-bit forgery that the lax verifier accepted (his
number, relayed, not re-run on my side).

If you get stuck, the line you read twice is the useful thing to send, not a
summary.
