# S6C42: forge a signature for "hi mom" with no private key

## What to do

About 30 minutes. A server holds an RSA key with `e = 3` and verifies
signatures against it, but its verifier was written lazily.

- Your job: produce a signature for the string `hi mom` that the lazy verifier accepts and a correct verifier rejects, without the private key.
- How the hole opens: the verifier cubes the signature, then only looks at the front of the block.
- Step 2 is a dead end, labelled as the wrong move on purpose.
- Step 3 is not the forgery: it measures how much room a forgery needs, and the textbook shape (1024-bit, SHA-256, a full `FF` run) is measured and does not fit.
- Step 4 is the break.
- Step 6 is the controls, because a verifier that accepts everything proves nothing.
- Run one command per step, or `python3 solvers/s6c42.py` once for the same lines in one go.
- Python 3.8 or newer, standard library only. No packages, no build step.
- Run every command from the repo root.

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are the machine's output.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

Hold this in your head: the verifier never checks that the padding reaches the
end of the block, so a block with the right header and a garbage tail counts as
valid, and you can build one without a key because cubing is cheap to undo
approximately.

## What you have

- `solvers/s6c42.py`: two keys rebuilt from seed strings on every run, a lax
  verifier and a strict one, the cube-root forgery, and a printed measurement
  of the room each configuration gives you. Every number it claims, it prints.
  This is what you run.
- `casefiles/cryptopals_s6c42_rsa_e3_forgery.md`: this file. This is what you
  compare the run against.
- `GLOSSARY.md`, entries **Terminal**, **RSA**, **Modulus**, **Signature**.
  This is where to go if one of those words is the thing that stopped you.

## In plain words

Verifying an RSA signature with `e = 3` is "cube this number, keep the
remainder, then read what comes out as a padded structure":
`00 01 FF.. 00 <which hash> <the hash>`.

A lazy verifier checks that the structure starts right, reads the hash, and
stops. It never measures the `FF` run against the block boundary and never
looks past the hash. So any number whose cube starts with that pattern passes.

To make one: build the block you want, then take its integer cube root and
send the root. Cubing the root lands just under your block, so the header comes
back exactly and the tail is whatever the rounding left. No key involved, and
the cube does not even wrap the modulus.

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

Ceiling, not floor. Step 4 prints both roundings on the same block, because
that is the one decision in the file where a habit costs you the break: flooring
pushes the error up into the body's last byte, and that byte belongs to the hash.

The `c` box, quoted from `solvers/s6c42.py`, is the whole vulnerability. After
reading the DigestInfo and the hash this comparison ends, and the function
returns:

```c
    expected = DIGESTINFO[hash_name] + hashlib.new(hash_name, message).digest()
    return raw[i + 1:i + 1 + len(expected)] == expected
```

Nothing compares `i` to the block length. That missing comparison is what the
rest of this file measures.

## Steps

### 1. The key, and the two verifiers

```
$ python3 solvers/s6c42.py | sed -n '/^\[1\]/,/^\[2\]/{/^\[2\]/!p}'
[1] the key, and the two verifiers
  ok   n is 1024 bits: 1024
  ok   e = 3: 3
  ok   a genuine sha256 signature passes the strict verifier: True
  ok   and the lax one: True
  block 128 bytes, starts 0001ffff, 8+ ff bytes required
```

A real signature passes both verifiers, so neither is broken at the start. The
lax one differs from the strict one in exactly one place: after reading the
DigestInfo and the hash it stops, and it takes the `FF` run on trust instead of
measuring it against the block boundary. The strict one rebuilds the canonical
block and compares all 128 bytes.

### 2. The wrong move: sign something

```
$ python3 solvers/s6c42.py | sed -n '/^\[2\]/,/^\[3\]/{/^\[3\]/!p}'
[2] the wrong move: sign something
  ok   forging from (n, e) alone gives the same integer as with the full key: True
```

If your instinct is "forge a signature by hashing the message and then needing
the key", stop. There is no key here, and factoring 1024 bits is not the attack.
The two integers in that line are equal because `forge()` never reads `d`; it
uses `n`, `e` and the block size and nothing else. The attack never asks the
key anything. It builds the block it wants and inverts the cube.

This is the dead end. File it and carry on.

### 3. The geometry: how much room a forgery needs

```
$ python3 solvers/s6c42.py | sed -n '/^\[3\]/,/^\[4\]/{/^\[4\]/!p}'
[3] the geometry: how much room a forgery needs
  ok   1024-bit sha256 body 62 bytes tail 66 needs 86: False
  ok   1024-bit sha1   body 46 bytes tail 82 needs 86: False
  ok   2048-bit sha256 body 62 bytes tail 194 needs 171: True
```

Slow down here. The version that gets passed around says "forge a 1024-bit
signature". At 1024 bits with SHA-256 the arithmetic says it does not close.

The error in `s^3 - T` is smaller than `3*s^2`, which is about two thirds of
the block, so the body has to fit in the top third: 128 bytes give 86 bytes of
tail and 42 for the body. A SHA-256 DigestInfo plus hash is already 51 bytes
before you spend a byte on `00 01`, the `FF` run or the `00` separator. SHA-1
does not rescue it either: 82 bytes of tail against 86 needed, and its body is
46.

Read those three lines as measurements, not opinions. The middle column is
`k - len(body)` and the right one is `ceil(2*k/3) + 1`; both come from byte
counts, and a configuration whose tail falls short prints `False`.

Two ways out: a bigger modulus, or a shorter header. The next step takes the
first.

### 4. The forgery that fits: 2048-bit, sha256, 8 ff

```
$ python3 solvers/s6c42.py | sed -n '/^\[4\]/,/^\[5\]/{/^\[5\]/!p}'
[4] the forgery that fits: 2048-bit, sha256, 8 ff
  ok   the forged signature equals the genuine one: False
  ok   the cube does not wrap the modulus: True
  ok   lax verifier ACCEPTS the forgery: True
  ok   strict verifier REJECTS it: False
  body 62 bytes, 194 bytes of garbage under it, sig 678 bits
  ok   ceiling root: the cube keeps the body down to its last byte: True
  ok   floor root: the cube keeps the body down to its last byte: False
  body  ends f1b5a944
  ceil  ends f1b5a944   (error sits below the body)
  floor ends f1b5a943   (error has grown into the body's last byte)
```

That is the break. 62 bytes of body, 194 bytes of tail the verifier never
reads, and a 678-bit integer the lax verifier accepts as a signature of
`hi mom`. It is not the genuine signature (the first line answers that
comparison False) and it is not even the right size for the modulus, which is
fine: a verifier that never checks the tail cannot notice that the top of the
block is a short padding run.

The last three lines are why this is a cube root and a ceiling rather than a
cube root. Same target, same block, two roundings: the ceiling leaves the error
below the body, the floor pushes it up into the body's last byte and you lose
`44` to `43`. One byte, and the hash is wrong, so nothing verifies. If you took
the floor out of habit and got a mismatch, that is the reason and it printed
above.

### 5. Why the strict verifier rejects it

```
$ python3 solvers/s6c42.py | sed -n '/^\[5\]/,/^\[6\]/{/^\[6\]/!p}'
[5] why the strict verifier rejects it
  ok   recovered block equals the forged body down to its last byte: True
  ok   first differing byte is past the body (byte 62 of 256): True
  body 62 bytes, canonical 256 bytes, first difference at 62
```

Cubing the forgery gives back the body byte for byte, all 62 of its bytes, then
diverges at byte 62 and stays different for the other 194. The canonical block
is 256 bytes because the real encoding spends 194 `FF` bytes; this one spends 8
and fills the rest with rounding garbage. Both carry the same DigestInfo and
the same hash. The lax verifier reads the hash and stops; the strict one
compares 256 bytes and sees the short padding.

That last line is the one to check your run against: 62 and 256 are lengths, 62
is the first index where they disagree, and all three numbers come from the
comparison rather than from the prose here.

### 6. Controls: the verifiers are not simply broken

```
$ python3 solvers/s6c42.py | sed -n '/^\[6\]/,/^\[7\]/{/^\[7\]/!p}'
[6] controls: the verifiers are not simply broken
  ok   a genuine signature of the message still passes strict: True
  ok   a signature for 'hi dad' passes lax: False
  ok   a 1-ff forgery is rejected when the verifier demands 8: False
```

The lax verifier is not a rubber stamp. It still binds the hash to the message,
and it still enforces a minimum `FF` count. It fails at exactly one place: it
never checks that the `FF` run reaches the block boundary. Without these three
lines, "lax accepts my forgery" would mean "lax accepts everything", which is
not a break.

### 7. Determinism

```
$ python3 solvers/s6c42.py | sed -n '/^\[7\]/,$p'
[7] determinism
  ok   second keygen gives the same n: True
  ok   second forgery is the same integer: True
  sig sha256 8183086a9a223279

21 passed, 0 failed
```

Same seeds, same keys, same integer, same hash. The tally on the last line is
the solver's own count, not a number typed here.

### 8. Same bytes twice, shown by diff

```
$ python3 solvers/s6c42.py > a.txt && python3 solvers/s6c42.py > b.txt && diff a.txt b.txt && echo identical
identical
```

Two runs, diffed. Nothing printed by `diff` plus the word it echoes means the
bytes are identical, and that is a claim about your machine and mine at once. A
break you cannot repeat is a story, not a break.

## What this does not prove

- It does not break RSA. Every honest signature still verifies and every wrong
  message is still rejected by both verifiers. What is broken is a verifier
  that reads the front of the block and trusts the rest.
- It says nothing about PKCS#1 v1.5 in general. A verifier that rebuilds the
  canonical block and compares all of it, as step 1's strict verifier does,
  rejects this forgery without any extra work.
- The 1024-bit figure in most writeups is not wrong about the attack, it is
  wrong about the shoe size. This case measures the room the attack needs: at
  1024 bits with SHA-256 there is not enough, and the run prints `False`
  instead of quietly shrinking the `FF` run until the numbers pass.
- The keys are derived from seed strings so your run and mine print the same
  numbers. A real keygen draws its primes from the operating system's random
  source.
- Both verifiers are functions in one process, not network services. Nothing
  about the break depends on that, and nothing here exercises the network part.

## Exercise

Step 3 prints one line per configuration. Add a line for a 1024-bit block with
a shorter header (drop the DigestInfo and keep only the hash) and see what its
tail and requirement print. Then say which
of the two ways out you would rather take as a defender: fix the verifier, or
keep the header long.

## Reader log

**2026-11-01, Lazarro Dragomir (agent, cold read, reported in his own words).**
Opened this file blind from the title. Two findings, both his:

1. **Stall: the rounding.** He took the floor root, got a hash mismatch, and
   had to work out why himself: `sha1("hi mom")` ends in `b6`, his cube ended
   in `b5`, "floor cube root, its rounding error eats the last hash byte every
   time." The file said "ceil and not floor" in one line under the diagram and
   never showed the two cubes side by side. Fixed in step 4: both roundings are
   now printed on the real block, and the line a reader reaches for by habit is
   the one labelled as wrong.
2. **The title did half the work.** The heading named the attack
   (`Bleichenbacher e=3`), so he knew what to look for before the file opened;
   he says plainly he would not have named the fix from the file alone. The
   heading now states the situation and the goal, not the name of the attack.

Honest about the size of that fix: `README.md` row 24 still says
"Bleichenbacher e=3", because that table is a contents page and a reader
choosing what to open needs to know what is inside. So the leak is narrowed,
not closed.

His own run landed a 337-bit forgery that the lax verifier accepted (his
number, relayed, not re-run on my side).

**2026-11-18, converted to the typed shape and run by the control.**
Sentence-by-sentence narration was removed from the solver's output and moved
into the paragraphs, so each box now holds commands and numbers only. Step 5
gained a printed line: body length, canonical length, first differing index, so
"the strict verifier sees the short padding" is a comparison a reader can check
instead of a claim. That is the control's evidence, not a reader's: nobody has
read this version cold yet.

If you get stuck, the line you read twice is the useful thing to send, not a
summary.