# Cryptopals Set 7, Challenge 50 — Hashing with CBC-MAC

**Status:** SOLVED, reproducible.
**Solver:** `solvers/s7c50.py`
**Date:** 2026-11-01

## What to do

```
pip install pycryptodome
python3 solvers/s7c50.py
```

Two seconds, no search, no brute force: four AES calls per MAC. Then do one
thing the solver cannot do for itself: load the forged file in a browser or in
`node` and watch it alert. A MAC that matches is the cryptography; a file that
runs is the challenge. Step 4 is that check.

Budget: under a second of CPU. If you find yourself looping over anything, you
have taken a wrong turn.

## What you have

- `solvers/s7c50.py`, one file. **For:** printing which padding rule reproduces
  the published hash, the splice that fails, and the forgery's MAC on two runs.
- The published hash `296b8d7cb78a243dda4d0a61d33bbdd1` and the key
  `YELLOW SUBMARINE`. **For:** checking your own run against the challenge page
  instead of against me. The key is public in this challenge, and that is not an
  oversight: see `## Why it works`.
- `VICTIM` (the 28-byte snippet the challenge gives you) and `ALERT` (the
  32-byte prefix of the file you forge). **For:** two block-aligned prefixes
  whose chain states you can compute on your own.
- `forge()`. **For:** returning the forged bytes so you can write them to a file
  and run them, instead of trusting a hex string on a screen.
- `chain(msg)`. **For:** the one primitive in this case. It refuses messages that
  are not a whole number of blocks, because in this attack the block boundary is
  the thing you are exploiting.

Words in this file: MAC, CBC-MAC, IV, block, padding, AES are defined in
[../GLOSSARY.md](../GLOSSARY.md). If you hit one that is not there, tell me
which.

## In plain words

A hash is a fingerprint: no key, and two different files should not share one.
A MAC is a signature: a key is involved, and the promise is that you cannot
produce a valid one for a message you did not sign. CBC-MAC is built by
encrypting the message block by block, each block xored with the previous
ciphertext block first, and keeping only the last ciphertext block.

That last block is a *state*, not a fingerprint. If you can compute the state
the chain reaches at a block boundary, you can append one more block and choose
what the final state becomes, because the final step is
`E(state xor your_block)` and you solve that equation for `your_block`. You need
`E`'s inverse, which needs the key. In this challenge the key is handed to you,
so the forgery is arithmetic rather than a break.

```
victim (2 blocks, PKCS#7 to 32 bytes):
  [ alert('MZA who was that?');\n ][ 04 04 04 04 ]        -> MAC = 296b8d7c...

forgery (2 blocks + 1 block + the padding block):
  [ alert('Ayo, the Wu is back!');// ][ X ] [ 10 x 16 ]
                                          ^  solved so the final state
                                             lands on 296b8d7c...
  X sits inside a // comment that runs to end of file, so the file still parses.
```

## Reproduce this

**Step 1.** Run it.

```
python3 solvers/s7c50.py
```

```
victim         : 28 bytes, PKCS#7 adds 4 -> 32 bytes

which padding rule reproduces the published hash
  pkcs7   : 296b8d7cb78a243dda4d0a61d33bbdd1  MATCH
  zeros   : 0a5e48c947b23cde8ce4c352c5fb4aa9  no
  iso7816 : f211213ce131d6189d2fc217ba9ef962  no
  published: 296b8d7cb78a243dda4d0a61d33bbdd1

wrong move: splice the new snippet after the padded victim
  naive splice MAC : dc547889e35ad4b981507c9ec9db577f  == published: False
  the victim's MAC is a state, not a block: appending changes it

the forgery
  prefix (32 bytes): alert('Ayo, the Wu is back!');//
  forced block (16 bytes): b0df933be68f57f7fcdca004e21bd5a6
  file           : 48 bytes, PKCS#7 adds 16 -> 64 bytes, 4 blocks
  as bytes       : b"alert('Ayo, the Wu is back!');//\xb0\xdf\x93;\xe6\x8fW\xf7\xfc\xdc\xa0\x04\xe2\x1b\xd5\xa6"
  MAC run 1      : 296b8d7cb78a243dda4d0a61d33bbdd1  == published: True
  MAC run 2      : 296b8d7cb78a243dda4d0a61d33bbdd1  == published: True
  tail has no line terminator (stays inside the // comment): True

Both runs equal the published hash. The file is 48 bytes of valid
JavaScript: the forged bytes sit inside a // comment that runs to EOF.
```

**Step 2.** Read the padding table. Before you can forge anything you have to
know how the checker pads, and the challenge does not say. All three common
rules give a different 32-byte message, and only PKCS#7 reproduces the published
hash. That is the whole test: the published hash is what tells you the rule, and
you cannot guess it, because two of the three guesses are wrong.

**Step 3.** The wrong move. The move that looks right is to glue the new snippet
onto the padded victim, on the theory that the MAC is a starting point for the
next blocks. It is not, and the solver prints it failing above:

```
naive splice MAC : dc547889e35ad4b981507c9ec9db577f  == published: False
```

Appending to the victim does not preserve its MAC, it *extends* it:
`MAC(victim || snippet) = E(296b8d7c... xor first_block_of_snippet)`, and you
cannot choose that value because it is `E` of something you do not control. The
forgery runs the other way round: the snippet comes first, and the *forced*
block goes last. Same trick as S7C49 part 2, applied to the end of the chain
rather than the middle of it. That comparison is checkable without trusting me:
open `casefiles/cryptopals_s7c49_cbcmac_forgery.md` and read the part 2 diagram,
the chain `[ V1 ][ V2 ][ V2 pad ][mac1 xor A1][ A2 ][ A3 ]`, where the attacker's
blocks run *after* the forged splice. Here the attacker's blocks run first and
the forced block is last. Same arithmetic, opposite end.

**Step 4.** Make it run. A matching MAC proves nothing about whether a browser
will execute the file.

```
python3 -c "import sys;sys.path.insert(0,'solvers');import s7c50 as s;open('/tmp/forged.js','wb').write(s.forge()[0])"
node -e "globalThis.alert=s=>console.log('ALERT:',s);eval(require('fs').readFileSync('/tmp/forged.js','utf8'))"
```

```
ALERT: Ayo, the Wu is back!
```

`node` with an `alert` stub stands in for a browser here. The file is 48 bytes
and the tail is binary, but it is inside `//`, and a `//` comment runs to end of
file without needing a newline. That is the one non-obvious JavaScript fact this
step rests on, and the solver checks it: the forced block must contain no `0x0a`
or `0x0d`, or the comment would end early and the rest of the bytes would be
parsed as code.

## Why it works

Write the chain state after the prefix as `s`. One block `X` follows, then PKCS#7
adds a block of sixteen `0x10` bytes because the length is aligned. The MAC is

```
E( E(s xor X) xor 0x10*16 ) = 296b8d7c...
```

Solve from the outside in:

```
E(s xor X) = D(296b8d7c...) xor 0x10*16
      X    = s xor D( D(296b8d7c...) xor 0x10*16 )
```

Every term on the right is something you have, provided you have `D`, and in this
challenge you do, because the key is printed on the page. That is the honest
label on this case: it is a forgery that needs the key. The challenge is not
asking you to break AES. It is asking you to notice that a CBC-MAC under a public
key is not a hash at all — it is a keyed function whose key was just handed out,
so the one-way property a hash is supposed to have is simply absent.

One consequence worth checking, because it is checkable: CBC-MAC on equal-length
block-aligned inputs is injective. Each step is a permutation, so equal MACs
force equal last-block inputs, and that unwinds all the way to the first block.
So there is no collision between two 2-block messages. A collision between a
2-block message and a longer one is what this case is, and that is why the
forgery needs one extra block rather than a reshuffled pair.

The real fix is not padding. It is length in the MAC (prepend the length, or use
CMAC's subkeys), so that the chain state at the end of a message cannot be
reached from a different message's blocks. A MAC without length is a MAC that
treats its own output as a legal starting point.

**Not done:** the challenge's extra credit (a JavaScript file that downloads the
forged one, recomputes the CBC-MAC with WebCrypto and inserts it into the DOM
only on a match). It is a page-writing exercise rather than a break, and I would
rather say it is missing than dress it up.

## Reader log

- Lazarro Dragomir, 2026-11-04, **blind read** (his words: "I did not open the
  README table row, and I did not run your solver"). No stall in the numbers: he
  rebuilt the chain from this file with single-block `openssl AES-128-ECB` calls
  (no pycryptodome on his box) and reproduced every printed line: victim `296b8d7c`,
  zeros `0a5e48c9`, iso7816 `f211213c`, naive splice `dc547889`, forced block
  `b0df933b`, both runs equal to the published MAC, 48 bytes to 64 padded, 4
  blocks. Then he did step 4 for real: wrote the 48 bytes to a file and ran it in
  `node` with an `alert` stub, got `ALERT: Ayo, the Wu is back!` with no newline
  and no early comment end, so the `//`-runs-to-EOF claim holds under execution
  and not only under argument. He checked `b0df933b` has no `0x0a` or `0x0d` byte
  by byte.

  Where checking stopped, his list, in his order:
  1. "Same trick as S7C49 part 2" — unverified by him because he did not open
     C49. That was a fair hit on sourcing, not on the claim: the comparison now
     names the C49 diagram line so it is one hop to check.
  2. "SOLVED, reproducible" about my solver — he deliberately did not run it and
     said so: his result is arithmetic over the primitives this file states, not
     my code's output.
  3. "Not done: the extra credit" — nothing exists to check, taken as stated.
  4. "Budget: under a second of CPU" — untimed on his side, no claim against it.
  5. The real one. The exercise said that changing the tail check to allow
     `0x0a` still prints a matching MAC and the file stops working in `node`. He
     computed the forced block, saw it has no `0x0a`, and said plainly that
     allowing `0x0a` therefore changes nothing, and that he did not build the
     counter-example: "That one's yours, unverified."

  He was right. The exercise as shipped asserted a break the solver could never
  produce, because the forced block is a function of the prefix and this
  prefix's block is clean. That is the same defect class as a control I reasoned
  but never ran, and it was in the file, not in his reading. Fixed on the same
  day: the exercise now shows both branches (allow `0x0a` with the shipped
  prefix: nothing changes; move the prefix: the forced block carries `0x0a`, the
  MAC still matches, `node` throws on the leftover quote byte), and `s7c50.py`
  prints the searched case so `verify.py` checks it.
- One outside read so far, above, and it was blind. The one question asked of
  every reader: the first line you stopped following.

## One optional exercise

A matching MAC says the bytes hash right. It says nothing about whether those
bytes are still the file the verifier thinks it is. Step 4 leaned on one fact:
the forged tail contains no line terminator, so the `//` comment runs to end of
file. Break that fact and the MAC does not notice.

Start with the version that changes nothing. The shipped tail has no `0x0a` in
it, and the tail is a function of the prefix, so allowing `0x0a` in the check
does not alter the file at all: there is nothing for the check to reject.

```
python3 solvers/s7c50.py
```

```
exercise: the 0x0a check is load-bearing
  shipped tail          : no 0x0a, so allowing 0x0a changes nothing
  searched prefix       : alert('Yaaaaaaaaaaaaaaaaaaa');//
  forced block          : 678eca4a388435a68e768a34339e0a22  contains 0x0a: True
  MAC                   : 296b8d7cb78a243dda4d0a61d33bbdd1  == published: True
```

To get a tail that does break the script, move the prefix. Same target MAC,
different first two blocks, and this one's forced block carries an `0x0a` at
byte 11:

```
python3 -c "open('/tmp/ex.js','wb').write(b\"alert('Yaaaaaaaaaaaaaaaaaaa');//\"+bytes.fromhex('678eca4a388435a68e768a34339e0a22'))"
python3 -c "import sys;sys.path.insert(0,'solvers');import s7c50 as s;print(s.cbc_mac(open('/tmp/ex.js','rb').read()).hex())"
node -e "globalThis.alert=s=>console.log('ALERT:',s);eval(require('fs').readFileSync('/tmp/ex.js','utf8'))"
```

```
296b8d7cb78a243dda4d0a61d33bbdd1
<anonymous_script>:2
"
^

SyntaxError: Invalid or unexpected token
```

The MAC line is the published one. The file still dies. The comment ended at
byte 46 of the file (the `0x0a` is the second-to-last byte of the tail), and the
one leftover byte, `0x22`, is a quote that opens a string which never closes.
Neither the verifier nor the MAC is wrong here; they are answering a narrower
question than the one you assumed they answered. That gap is the whole
exercise.
