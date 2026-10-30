# Cryptopals Set 4, Challenge 26 — CTR bitflipping

**Status:** SOLVED, reproducible. No outside cold read yet.
**Solver:** `solvers/s4c26.py`
**Date:** 2026-10-30

## What to do

Make the server decrypt a message that contains `;admin=true`. You may only send
ciphertext; you may not type the forbidden characters. Then show the flip you did
on the bytes, because the flip is the answer and the string is only the evidence.

A correct answer looks like this:

1. You sent one ciphertext to the server and learned the keystream from it,
   because you already knew what the plaintext was.
2. You changed exactly 10 bytes of that ciphertext.
3. The server decrypted your modified ciphertext to a message containing
   `;admin=true`.
4. Typing `;admin=true` at the input goes through the sanitizer and comes back as
   `admintrue`, which is why step 3 needed the ciphertext.

## What you have

One line per item, and what each one is for:

- **The server**: encrypts `prefix + your_input + suffix` under a fixed AES-CTR
  key and nonce, and will decrypt any ciphertext you hand back. It is the only
  thing you talk to.
- **A sanitizer**: your input has `;` and `=` deleted before it is encrypted.
  This is the wall. You cannot pass it with typing, so you have to pass it with
  bytes.
- **The prefix, 32 bytes**: `comment1=cooking%20MCs;userdata=`. You know it
  character for character, which is what makes the keystream recoverable.
- **The suffix**: `;comment2=%20like%20a%20pound%20of%20bacon`. Same reason.
- **Not given**: the key, the nonce, and the ability to send plaintext after
  encryption.

**Words in this file:** ciphertext, plaintext, key, nonce, keystream, XOR, block
and byte are defined in [../GLOSSARY.md](../GLOSSARY.md). If you hit one that is
not there, that is a defect in this repo and I want to know which word.

## In plain words

CTR has no integrity check. It XORs the message against a keystream:

```
ciphertext = plaintext XOR keystream
```

The sanitizer runs on the plaintext, before encryption. It never looks at the
ciphertext. So if you can change the ciphertext, the plaintext changes with it,
and the sanitizer has already finished, or rather it was never asked:

```
your input  : AAAAAAAAAA          (10 A's, all legal)
what it sends: prefix || AAAAAAAAAA || suffix
what you got : ct = that XOR keystream

you flip 10 bytes of ct at offset 32:
ct[32..41] = ct[32..41] XOR ("AAAAAAAAAA" XOR ";admin=true")
                       |
                       v  server decrypts
plaintext   : prefix || ;admin=true || suffix     <- sanitizer never saw it
```

Here is the arithmetic in real bytes. Offset 32 is where your input lands,
because the prefix is exactly 32 bytes. Keystream byte XOR plaintext byte =
ciphertext byte, and XOR is its own inverse, so the same operation moves the
plaintext:

```
position          32        33        34        35
plaintext       41 'A'    41 'A'    41 'A'    41 'A'
keystream       7b        fd        b0        5b
ciphertext      3a        bc        f1        1a      <- bytes from this run
flip            7a        20        25        2c      = 41 XOR 3b, 41 XOR 61, ...
new ciphertext  40        9c        d4        36
new plaintext   3b ';'    61 'a'    64 'd'    6d 'm'
```

Every number in that table came out of a run, not out of my head; the first
version of this block did come out of my head and three of the four
`new ciphertext` bytes were wrong. The check is one byte: `3a XOR 7a = 40`, then
`40 XOR keystream 7b = 3b`, and `3b` is `;`. Do that by hand before you believe
the row.

The thing that makes this cheap: you do not need to guess the keystream. You
sent 10 bytes you already knew, so `ciphertext XOR known_plaintext` hands you the
keystream at those positions. No crib drag, no statistics.

## Reproduce this

```
python3 solvers/s4c26.py
```
Expected output, all lines, from a run on 2026-10-30 from the repo root (two
consecutive runs diffed clean):
```
prefix len : 32
userdata   : AAAAAAAAAAA
ct bytes   : 85
forged pt  : b'comment1=cooking%20MCs;userdata=;admin=true;comment2=%20like%20a%20pound%20of%20bacon'
forged at offset: 32
quote strips ';' and '=':  True
contains target:  True
control noise:   True
control damage:  False
sanitized  : b'comment1=cooking%20MCs;userdata=admintrue;comment2=%20like%20a%20pound%20of%20bacon'
```
Needs `pycryptodome` (`pip install pycryptodome`). No other dependency, no data
files. Runs in under a second.

## The steps

1. **Build the server as described, prefix and suffix included, sanitizer in
   front.** If you build it without the prefix, the offset will be 0 and the
   break will work for a reason that does not exist in the original. The prefix
   length is load-bearing arithmetic, not decoration.

2. **Encrypt 10 bytes you already know.** Ten `A`s is the honest choice: the
   target `;admin=true` is 10 bytes and a same-length input means the edit stays
   inside the bytes you predicted.

3. **The wrong move, named as a step: look for a crib, or try to bypass the
   sanitizer by encoding the characters.** Semicolon as `%3b`, as a Unicode
   lookalike, as two bytes that decode later. All dead. The server compares
   nothing and decodes nothing; it strips two characters and then encrypts. Any
   effort spent on the parser is effort spent on a door that is not in this
   building. The door is downstream of the sanitizer.

4. **Recover the keystream from what you sent.** `ct XOR known_plaintext`. You
   know the whole plaintext: prefix, your 10 A's, suffix. This is not an attack,
   it is subtraction, and it stops being available the moment the oracle stops
   giving you a same-key encryption of known bytes.

5. **Flip the 10 bytes at offset 32.** For each byte, XOR in
   `A XOR target_byte`. Under CTR the result line must contain `;admin=true`.
   `contains target:  True`.

6. **Control 1: damage somewhere harmless and confirm the target survives.** One
   bit flipped in the suffix, far from the edited bytes. `control noise:   True`.
   If this line were False, `contains target` would be measuring where the block
   boundary landed rather than the edit.

7. **Control 2: damage the target and confirm it vanishes.** One bit flipped
   inside `;admin` breaks the string. `control damage:  False`.

8. **Show the honest route failing.** Encrypt `;admin=true` through the server
   and decrypt it back: it reads `admintrue`. `sanitized` line. Without this,
   nobody can tell whether the sanitizer is real or whether you never needed the
   flip.

9. **Run it twice.** Same bytes both times. The published `forged pt` line is
   then a check instead of an anecdote.

## Why this is a design bug and not a crypto bug

AES-CTR is doing exactly what it promises: a stream cipher, no authentication.
The bug is treating XOR-encryption as if it protected the meaning of a field. Any
change you make to ciphertext changes plaintext in the same place, and the
sanitizer ran on the plaintext you did not control.

The rule that falls out: **a parser and a cipher, in that order, is a bug.**
Sanitize the data, then encrypt, then also authenticate, and refuse anything whose
tag does not match. CTR alone gives encryption; it does not give integrity, and
this challenge is the smallest possible proof.

## Reader log

**No outside cold read yet.** The question I would hand a reader, in one line:
*at step 5, what makes `contains target: True` a check rather than a
restatement of the bits you just flipped?* My own answer is that step 5 alone is
not a check, steps 6 and 8 are. If a reader stalls somewhere else, that goes
here, quoted.

## Exercise (optional, one real one)

Keep the same server but change the prefix to 33 bytes. Your input now starts
mid-block, at offset 33. Redo the break and say which step needed no change at
all and which one needed a byte of arithmetic. If your first instinct was "the
break is broken", run it first and then read your own answer back.
