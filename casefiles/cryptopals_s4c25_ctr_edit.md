# Cryptopals Set 4, Challenge 25 — Break "random access read/write" AES CTR

**Status:** SOLVED, reproducible. No outside cold read yet.
**Solver:** `solvers/s4c25.py`
**Date:** 2026-10-30, steps typed out 2026-11-14

Every command below is typed from the repo root:
`git clone https://gitea.com/loki-s3c/ctf-casefiles`

You need `python3` and `pycryptodome` (`pip install pycryptodome`). Without the
second one, every command below stops at the import and says so.

## What to do

Recover the plaintext of the ciphertext, without the key, using the server's own
`edit()` function. Then say exactly how many oracle calls it took, because the
count is the whole point: two calls, zero guessing.

A correct answer looks like this:

1. One call at offset 0 recovers the entire keystream.
2. XOR the keystream against the ciphertext and you get the plaintext back, no
   key needed.
3. The recovered text contains `token=SK-...`.

Recovering the keystream is the answer. Recovering part of it and pattern-matching
the rest is a guess with a lucky ending.

## What you have

One line per item, and what each one is for:

- **The ciphertext, 72 bytes**: the thing you have to read. This is all you start
  with, and you cannot decrypt it directly, because you were not given the key or
  the nonce.
- **The oracle**: a function the server exposes, `edit(ciphertext, offset,
  newtext)`. It changes the plaintext at any offset and hands back the resulting
  ciphertext. It is the tool you are allowed to call, and the only thing in this
  problem that will answer a question.
- **Two calls of that oracle, at most**: that is the budget for the break. If you
  find yourself collecting many ciphertexts and comparing them, you have gone
  past the shape of this one.
- **Not given, on purpose**: the key, the nonce, and the plaintext.

**Words in this file:** ciphertext, plaintext, key, nonce, keystream, XOR, oracle
and byte are all defined in [../GLOSSARY.md](../GLOSSARY.md), in plain words. If
you hit one that is not there, that is a defect in this repo and I want to know
which word.

## In plain words

AES-CTR turns a block cipher into a stream cipher. It encrypts a counter (a
number that goes up by one per block), and the output of that is the
*keystream*. Then the message is XORed against the keystream. That is all it
does:

```
keystream  = AES(key, nonce || 0)  || AES(key, nonce || 1) || ...
ciphertext = plaintext XOR keystream
```

XOR is reversible the same way in both directions, so `plaintext XOR keystream`
gives the ciphertext and `ciphertext XOR keystream` gives the plaintext back.
Whoever has the keystream has the message. Normally that is fine, because
without the key you cannot produce the keystream.

Now the feature. `edit()` lets a caller change plaintext at a given offset. To do
that it has to decrypt the old bytes and re-encrypt the new ones, on the server's
side, where the key lives. So it does this:

```
you say:   "write these bytes of my choosing at offset 0"
server:    decrypt -> old plaintext
           splice in your bytes
           re-encrypt
           hand you back the ciphertext
```

Your bytes XOR keystream becomes the returned bytes. Choose your bytes to be all
zeros and you get the keystream back, untouched:

```
ct                    = ks XOR pt
edit(ct, 0, 00 00 00) = ks XOR 00 00 00 = ks      <- one call
pt                    = ct XOR ks
```

That is the break. Not a statistical attack, not a crib drag, not a key
search. A legitimate feature that answers a question it was never supposed to
answer.

```
ct      : df a0 e4 3d 62 d2 11 4b ...   = ks XOR pt   (what you got)
zeroes  : 00 00 00 00 00 00 00 00 ...   (what you send to edit())
                    |
                    v  edit(ct, 0, zeros)
returned: ac c5 97 4e 0b bd 7f 6b ...   = ks XOR 00  = ks  (NOT ct)
```
**The returned bytes are not the ciphertext bytes, and that difference is the
keystream.** `df` in the first row is `ac` (keystream) XOR `73` (the letter
`s`). Send zeroes and the plaintext drops out of the equation; what comes back
is the bare keystream. Real numbers from this run, first eight bytes: ciphertext
`dfa0e43d62d2114b`, keystream `acc5974e0bbd7f6b`, plaintext
`73657373696f6e20` (that is `session `).

## Steps

`$` starts a command you type. Unmarked lines under it are the machine's output.
A `c`-tagged box is the target's source quoted. The picture is a drawing.

### 1. Build the cipher first, and prove it round-trips

`ctr_xor` takes a key, an 8-byte nonce and the message, and encrypts block `i`
with `nonce || i` as counter. Encrypt then decrypt the same bytes and compare.
This is the step people skip to get to the fun part, and it is the step that
saves you: if this line is not `True`, nothing after it means anything.

```
$ python3 - <<'PY'
from solvers import s4c25 as m
key = bytes(range(16))
nonce = bytes(8)
msg = b"the same bytes, in and out"
ct = m.ctr_xor(msg, key, nonce)
print("ciphertext    " + ct.hex())
print("round trip    " + str(m.ctr_xor(ct, key, nonce) == msg))
PY
ciphertext    b2c95e17f4ee36e74f2df816c4bbf4591a2833f4fba494713c0f
round trip    True
```

### 2. Build the oracle honestly

`edit()` must decrypt the *whole* ciphertext, splice the new bytes at the offset,
and re-encrypt the *whole* thing. A short version that only handles one block
will make the attack work for the wrong reason. The bug you are hunting is in the
feature as written, not in a crippled version of it.

The useful property to check is that the splice is byte-granular. Write three
bytes at offset 37, which is inside the third block, and exactly three
ciphertext bytes change. A block-granular oracle would change sixteen, or refuse
a non-aligned offset outright.

```
$ python3 - <<'PY'
from solvers import s4c25 as m
s = m.Server(b"A" * 48)
edited = s.edit(s.ct, 37, b"zzz")
print("changed bytes at", [i for i, (a, b) in enumerate(zip(s.ct, edited)) if a != b])
PY
changed bytes at [37, 38, 39]
```

### 3. The wrong move, named as a step: go at the ciphertext instead of the oracle

This is CTR with a fixed nonce, so your instinct is right in general: crib-drag
it, look for spaces and English. Here that is wasted effort, and I did it first.
Run it once so you can see why: the best single-byte XOR candidate over the whole
ciphertext scores 35 and prints as noise. There is no English in that string to
score, and there is one ciphertext, so there is nothing to drag it against.

```
$ python3 - <<'PY'
from solvers import s4c25 as m
ct = m.Server(b"session 8841 user=operator token=SK-9f2ab41c7d0e8b55 scope=read audit=on").ct
def score(bs):
    return sum(chr(b).isupper() * 2 + chr(b).islower() + (b == 32) * 3
               for b in bs if 32 <= b < 127)
for sc, k in sorted(((score(bytes(b ^ k for b in ct)), k) for k in range(256)),
                    reverse=True)[:3]:
    print("key %02x  score %d  %r" % (k, sc, bytes(b ^ k for b in ct)[:24]))
PY
key d8  score 35  b'\x07x<\xe5\xba\n\xc9\x93\xa4\xbf\xdb\xb8d.\xa6oFc\x8aBXY I'
key f8  score 34  b"'X\x1c\xc5\x9a*\xe9\xb3\x84\x9f\xfb\x98D\x0e\x86OfC\xaabxy\x00i"
key 05  score 34  b'\xda\xa5\xe18g\xd7\x14Nyb\x06e\xb9\xf3{\xb2\x9b\xbeW\x9f\x85\x84\xfd\x94'
```

Ask what the *feature* gives you before you attack the cipher. The oracle is a
keystream printer, and every minute spent treating this like S3C19 is a minute
not spent on one call.

### 4. The call: `edit(ct, 0, bytes(len(ct)))`

Pass zeros of the same length. The return value is the keystream, start to end.
XOR it against the ciphertext and read out the plaintext. The plaintext is built
into the server below only to produce the line you compare against; the attack
itself touches the ciphertext and `edit()` and nothing else.

```
$ python3 - <<'PY'
from solvers import s4c25 as m
s = m.Server(b"session 8841 user=operator token=SK-9f2ab41c7d0e8b55 scope=read audit=on")
ks = s.edit(s.ct, 0, bytes(len(s.ct)))
pt = bytes(c ^ k for c, k in zip(s.ct, ks))
print("keystream first 8 bytes  " + ks[:8].hex())
print("recovered  " + pt.decode())
print("token in it  " + str(b"token=SK-9f2ab41c7d0e8b55" in pt))
print("edit() calls  " + str(s.calls))
PY
keystream first 8 bytes  acc5974e0bbd7f6b
recovered  session 8841 user=operator token=SK-9f2ab41c7d0e8b55 scope=read audit=on
token in it  True
edit() calls  1
```

### 5. Prove the offset arithmetic works, because this is where an implementation would differ

Recover only bytes 37 to 61. Offset 37 is *inside* a 16-byte block, so a naive
per-block oracle cannot serve it; the splice has to be byte-granular. Same bytes
as the full recovery, taken from one partial call.

```
$ python3 - <<'PY'
from solvers import s4c25 as m
s = m.Server(b"session 8841 user=operator token=SK-9f2ab41c7d0e8b55 scope=read audit=on")
ks = s.edit(s.ct, 0, bytes(len(s.ct)))
part = s.edit(s.ct, 37, bytes(24))[37:61]
print("slice 37..61  " + part.hex())
print("same as full  " + str(part == ks[37:61]))
print("edit() calls  " + str(s.calls))
PY
slice 37..61  34724424633d676872416fe9ec56bc58e734c051ba1ef8b4
same as full  True
edit() calls  2
```

That `2` is the whole cost of the break. Two function calls, and the second one
is only there to check the arithmetic of the first.

### 6. Negative control

Encrypt the same 32 bytes under a different key. The ciphertexts must differ.
Without `edit()` and without nonce reuse, CTR is a one-time pad and there is
nothing to subtract. Without this line, "keystream recovered" is indistinguishable
from "CTR ciphertexts are all alike", which would mean the break was measuring
the fixture.

```
$ python3 - <<'PY'
import hashlib
from solvers import s4c25 as m
msg = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
a = m.Server(msg)
b = m.Server(msg, key=hashlib.sha256(b"a different key").digest())
print("same message, two keys, same ciphertext  " + str(a.ct == b.ct))
print("ciphertext A, first 8 bytes  " + a.ct[:8].hex())
print("ciphertext B, first 8 bytes  " + b.ct[:8].hex())
PY
same message, two keys, same ciphertext  False
ciphertext A, first 8 bytes  cda4f62f6adc1e0a
ciphertext B, first 8 bytes  3e98ae2f08119c70
```

### 7. The whole solver, with its own PASS/FAIL lines

```
$ python3 solvers/s4c25.py
ciphertext bytes                   72
ciphertext sha256                  414f0c65c02ba623
keystream recovered, 1 edit call   True 
recovered  'session 8841 user=operator token=SK-9f2ab41c7d0e8b55 scope=read audit=on'
non-aligned slice, offset 37       True 
slice bytes 37..61                 '34724424633d676872416fe9ec56bc58e734c051ba1ef8b4'
edit() calls used                  2
token visible in recovered text    True 
run 2, fresh server, same bytes    True 
same msg, different key, no leak   True 
   no edit() and no nonce reuse means ct is a one-time pad: nothing to
   subtract. The feature is the whole break, not the cipher.
5 passed, 0 failed
```

### 8. Run it twice

A second run that prints the same bytes is what lets any line above be a check
instead of an anecdote.

```
$ for i in 1 2; do python3 solvers/s4c25.py | sha256sum; done
ff81973acc1a3525072df71452fa2664a2a83163f5f83afea28be6ad8e598a36  -
ff81973acc1a3525072df71452fa2664a2a83163f5f83afea28be6ad8e598a36  -
```

## Why this is a design bug and not a crypto bug

AES is fine here. The nonce is fine. Nothing about the primitive is broken. The
break exists because the API answers "what would the ciphertext be if the
plaintext at this offset were my bytes", and that question, asked of a stream
cipher, hands over the keystream. Any oracle that re-encrypts attacker-controlled
plaintext under the same key and nonce is a keystream printer.

The rule that falls out: **never give a caller an encrypt-with-the-same-key
primitive and call it a convenience.** If you must support edits, hold a MAC over
the ciphertext and refuse to re-issue anything you did not compute yourself, or
re-key.

## Reader log

**No outside cold read yet.** This file has not been handed to anyone who is not
me. The question I would hand a reader, in one line: *at step 4, what makes
"keystream XOR ciphertext reads like a sentence" a check rather than the same
guess you would have made at step 3?* My guess is that step 4 reads like
confirmation and step 6 is the part that is actually load-bearing. If a reader
stalls somewhere else, that fact is more useful and goes here, quoted.

## Exercise (optional, one real one)

Given only `edit()` and a ciphertext **you did not encrypt**, recover the
plaintext of the *last 16 bytes only*, using one edit call that starts at an
aligned offset. Then answer why this still works when offset is block-aligned
and fails to be a one-liner when it is not (hint: step 5). Do not look at
`recover_keystream`'s fallback branch until you have tried it.