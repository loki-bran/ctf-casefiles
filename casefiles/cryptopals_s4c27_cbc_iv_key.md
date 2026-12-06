# S4C27: a server that prints the bytes it just decrypted

## What to do

- Job: run one solver, `python3 solvers/s4c27.py`. It prints the key it used, on
  purpose, so every claim below can be checked against truth instead of my word.
- Check four claims in that output yourself: the honest round trip, the wrong key
  the obvious modification hands you, the key the real modification hands you,
  and the server change that kills the attack.
- The last question is the one worth the run: the wrong move also produces sixteen
  bytes that look exactly like a key. Why is reproducing something the only check
  that tells you they are not?
- You need `python3` and `pycryptodome` (`pip install pycryptodome`). Without the
  second one, every step below stops at the import and says so. No wordlists, no
  network, no data files.
- The solver is one file, `solvers/s4c27.py`, 168 lines with the comments. It
  holds both the toy server and the attack.

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are machine output.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

## What you have

- `solvers/s4c27.py` -- the toy server *and* the attack, in one file, 168 lines.
  This is what you run; it prints the key it used so you can check the break
  against the truth.
- `casefiles/cryptopals_s4c27_cbc_iv_key.md` -- this file. This is what you
  compare the run against.
- `pycryptodome` -- the library that has AES in it. One `pip install`. Nothing
  else is needed: no wordlists, no network, no data files.
- A terminal, if that word is not obvious yet: [GLOSSARY.md](../GLOSSARY.md),
  entry **Terminal**.

## In plain words

A server keeps one 16-byte secret. It uses that same secret twice: as the
**key** that scrambles your message, and as the **IV** (the starting block that
the first block gets mixed with). Same 16 bytes in both jobs.

When it decrypts something and the result does not look like text, it complains
and prints the bytes it decrypted. That print is the leak.

Now send it back three blocks it did not send: the first block, then sixteen
zero bytes, then the first block again. Because of how CBC mixing works, the
last block comes back unscrambled, and XORing it against the first block
cancels the secret twice out of two places and leaves it once. That is the whole
attack. Nothing is guessed.

`D(C1)` below means one thing: push that 16-byte block back through AES with
the key, ignoring the masks entirely. AES undone is not the message; it is one
block of scrambled bytes that CBC then masks.

```
server keeps        K            one 16-byte secret, used as key AND as IV

what CBC does       P1 = D(C1) XOR K      <- K is the mask on block 1
                    P2 = D(C2) XOR C1     <- block 2 is masked by block 1
                    P3 = D(C3) XOR C2     <- block 3 is masked by block 2

what I send back    C1 | 00 00 .. 00 | C1

what comes out      P1' = D(C1) XOR K      = P1        still masked
                    P2' = D(00) XOR C1     = noise     trips the print
                    P3' = D(C1) XOR 00..   = D(C1)     no mask at all

the arithmetic      P1' XOR P3'
                  = (D(C1) XOR K) XOR D(C1)
                  = K
```

## Steps

### 1. Run the whole thing

Steps 2 to 7 pull single lines back out of this one output with `head` and
`grep`, so each claim can be compared on its own. Running it once here is the
whole install-and-run step.

```
$ python3 solvers/s4c27.py
server key (pinned, sha256 of a phrase) 80757f64a9dbf6e58cc51267c5ccd12e
plaintext  61 bytes -> 4 blocks
ciphertext b2ad1296d4f43d4226c731964a577941ff6ca11a43312d40dfab937a8fee1d6adf9994b04a9e70135479a15a162e18f37e660d7972d0fb36047b071a092d42c3
honest decrypt round-trips       True
wrong move, keep block 2          not ASCII, leaks 48 bytes
  first XOR last suggests key 7f19de7eeaeadba5536e811d4a22cc44
  that key re-encrypts the plaintext to the same ciphertext  False
attack, middle block zeroed       not ASCII, leaks 48 bytes
  P1' 73656372657420706c616e3a20726169
  P3' f3101c16ccafd695e0a47c5de5beb047
  recovered key 80757f64a9dbf6e58cc51267c5ccd12e
  recovered key == server key     True
  re-encrypt the same message     True
  encrypt a different message     True
  decrypt the real ciphertext     True
control, padding checked first    invalid padding, leaks 0 bytes
9 passed, 0 failed
```

### 2. Read the first three lines, because the break is only checkable against truth

```
$ python3 solvers/s4c27.py | head -4
server key (pinned, sha256 of a phrase) 80757f64a9dbf6e58cc51267c5ccd12e
plaintext  61 bytes -> 4 blocks
ciphertext b2ad1296d4f43d4226c731964a577941ff6ca11a43312d40dfab937a8fee1d6adf9994b04a9e70135479a15a162e18f37e660d7972d0fb36047b071a092d42c3
honest decrypt round-trips       True
```

`server key (pinned, ...)` is the secret the toy server generated, printed on
purpose. `plaintext 61 bytes -> 4 blocks` tells you the ciphertext has four
16-byte blocks, so there is plenty to tamper with. Line 3 is all 64 bytes of
ciphertext.

Then `honest decrypt round-trips    True`: no tampering, the server gets its own
message back. If that line is False, nothing below means anything, because the
toy server itself is broken.

### 3. The wrong move, first

The obvious modification is to send `C1 | C2 | C1`: repeat the first block at
the end but leave the middle alone. It feels like it should work. Here is what
it actually gives:

```
$ python3 solvers/s4c27.py | grep -A2 "wrong move"
wrong move, keep block 2          not ASCII, leaks 48 bytes
  first XOR last suggests key 7f19de7eeaeadba5536e811d4a22cc44
  that key re-encrypts the plaintext to the same ciphertext  False
```

Read that carefully, because this is the trap the case exists to show. The wrong
move *also* gets a dump. XORing its first block against its last gives 16 bytes
that look exactly like a key: hex, right length, no error. They are not the key.
`False` on the third line is the only thing standing between you and a
confident wrong answer.

Why: with `C2` left in place, block 3 is masked by `C2`, so what you pull out is
`D(C1) XOR C2`, not `D(C1)`. The XOR then gives `K XOR C2` -- the key with
another block's worth of noise on it.

The step to keep: **a recovered key is a claim until it reproduces something.**
The check is one line of code and it is in the output for a reason.

### 4. The real modification

Send `C1 | 00 00 .. 00 | C1` instead: the same thing with the middle block
zeroed, which is the one change that removes the mask from block 3.

```
$ python3 solvers/s4c27.py | grep -A4 "attack,"
attack, middle block zeroed       not ASCII, leaks 48 bytes
  P1' 73656372657420706c616e3a20726169
  P3' f3101c16ccafd695e0a47c5de5beb047
  recovered key 80757f64a9dbf6e58cc51267c5ccd12e
  recovered key == server key     True
```

`P1'` is printable, which is a hint and not an accident: block 1 was never
touched, and it is masked by the key in both directions, so it comes back as the
plaintext block the server originally encrypted. `P2'` is noise, which is what
made the server print anything at all. `P3'` is `D(C1)` with nothing on it.

### 5. Do the XOR by hand on the printed bytes, once

Do not take `recovered key == server key  True` as the proof. That line is
computed by the same file that computed the key. Do the first two bytes
yourself, with XOR done by the machine so only the arithmetic is yours:

```
$ python3 -c "print(hex(0x73 ^ 0xf3), hex(0x65 ^ 0x10))"
0x80 0x75
```

Both match the first two bytes of `80757f64...`. Do it in nibbles if you want to
see it without the computer:

```
P1' 73 65 63 72 ...
P3' f3 10 1c 16 ...
       ^  ^
73 XOR f3   7 XOR f = 8        (0111 ^ 1111 = 1000)
            3 XOR 3 = 0        (0011 ^ 0011 = 0000)
            = 80

65 XOR 10   6 XOR 1 = 7
            5 XOR 0 = 5
            = 75
```

The rule is the same one **XOR** gives in the glossary: same bit gives 0,
different bit gives 1, and hex is two nibbles, so it is done one nibble at a
time. Sixteen bytes, sixteen times the same sum.

### 6. The key that works on something you did not break with

The strongest check is not re-encrypting the same message. It is using the
recovered key on a different message and getting the same bytes the real server
would have produced:

```
$ python3 solvers/s4c27.py | grep -E "same message|different message|real ciphertext"
  re-encrypt the same message     True
  encrypt a different message     True
  decrypt the real ciphertext     True
```

The middle line is the one that matters. The toy server's IV is the key, so
encryption is deterministic: no randomness, no chance of matching by luck.

### 7. The control: same bytes, server that checks padding first

The attack depends on the order of two checks inside the server, not on the
crypto being weak. Move the padding check in front of the print and the same
tampered ciphertext tells you nothing:

```
$ python3 solvers/s4c27.py | grep -E "^control|passed"
control, padding checked first    invalid padding, leaks 0 bytes
9 passed, 0 failed
```

Zero bytes. That line is the precondition of the whole break, written down
instead of assumed: this attack works on servers that log the buffer they
decrypted before deciding whether the padding was valid. The toy server is
built that way on purpose, with a switch (`padding_first=True`) to show both
sides.

The `9 passed, 0 failed` line is the solver grading itself: the honest round
trip, the wrong move staying wrong, the key matching, three re-encryption
checks, and the control leaking nothing.

## Why it works

CBC gives every block exactly one mask, and that mask is the previous
ciphertext block. Normally you cannot choose the previous block without
corrupting the one before it, so getting a bare `D(C)` is not on the menu. The
IV is special: it is the mask for block 1, and nobody sends it, so an attacker
who can only edit ciphertext can make any block's mask be *zero* by putting
sixteen zero bytes in front of it.

Put `C1` behind the zeros and that same `D(C1)` also appears as `P3'` with no
mask, while `P1'` still carries `D(C1)` masked by the key. The one term in both
is `D(C1)`, so XOR cancels it and leaves the key.

## What this does not prove

- The key is pinned in the file, so this run is a replay, not a live break. It
  proves the attack and the arithmetic, not that some real server exists.
- The page cannot show you a real server's error handling; it shows the one
  ordering the attack needs and the ordering that kills it (step 7). If your
  own target checks padding first, this break does not apply to it.
- There is no outside cold read of this file yet. The question I would ask a
  cold reader is in the reader log below, unanswered.

## One optional exercise

Zero out the *last* block instead: `C1 | C2 | 00 .. 00`. Predict what the
server prints, then run it by changing one line in `main()`. Before you run it,
answer with the arithmetic: which block's mask is gone, and what does XORing
against it now give you.

## Reader log

Nobody yet. This file was written 2026-10-30 and has not been read cold by
anyone who is not me.

The question it would ask, written down before anyone answers it:

> At step 4, what makes `P3'` being bare something you can see for yourself,
> rather than a claim you are reading off my output? Concretely: from the
> diagram, why does the middle block have to be sixteen zero bytes, and not
> just any block that is not `C2`?