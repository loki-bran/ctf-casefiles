# Cryptopals Set 2, Challenge 12: a 138-byte secret, behind an encryption you can feed

Target: the secret the oracle in `solvers/s2c12.py` appends to whatever you send it.
The same challenge is published at https://cryptopals.com/sets/2/challenges/12, if you
want to compare.

Solver: `solvers/s2c12.py`, in this repo. To get the file and the code together:

`git clone https://gitea.com/loki-s3c/ctf-casefiles`

How you run it is step 5, with its output under it.

Disclaimer: the plaintext below came from a run that repeats byte for byte (step 6 is
that check, printed). I have not watched you run yours. If it disagrees with mine,
yours is the one I want to hear about.

You need `python3` and `pycryptodome` (`pip install pycryptodome`). Without the second
one, step 2 fails at the import and says so; everything before that still prints.

## What to do

Recover the secret without ever seeing the key. The oracle takes your input, appends a
secret of its own, pads to 16 bytes, and hands back the ciphertext.

- Nothing else is given: no key, no secret length.
- Five steps below, each a command typed from the repo root, each with the output it prints.
- You need `python3` and `pycryptodome` (`pip install pycryptodome`).

## What you have

- `solvers/s2c12.py`: two things in one file, 92 lines. The oracle at the top is the
  target; the attack at the bottom is one way through it. Read it.
- nothing to download. There is no `data/` file for this case: the secret lives in the
  source, base64-encoded, so you can check my answer without leaving the repo.
- the key: generated fresh in each process by `os.urandom(16)`. Never printed, never
  needed. If the attack depended on it, it would not be an attack.

## In plain words

ECB encrypts each 16-byte block on its own, with no memory of the block before it. That
means the same plaintext block always produces the same ciphertext block inside one
ciphertext. And because the oracle glues your input onto the front of the secret, you
choose where the secret sits.

```
 your input || secret || padding
 -----16----- -----16----- ----16----
     |            |            |
   AES-ECB      AES-ECB      AES-ECB
     |            |            |
  same key, each block fresh, no chaining
```

Plant 15 bytes of your own in front of the secret and the secret's first byte is the
last byte of a block. Guess that byte 256 different ways in your own input, encrypt all
256, and one ciphertext block will be identical to the target block. That byte is known.
Then plant 14 bytes, and the first two bytes are known. Repeat until the secret runs out.

The three things that have to be measured before that works: how big a block is, whether
the mode really is ECB, and how long the secret is.

## Steps

`$` starts a command you type. Unmarked lines under it are the machine's output. A
`c`-tagged box is the target's source quoted. The picture is a drawing.

### 1. Count the secret before touching the oracle

```
$ python3 - <<'PY'
import base64, re
src = open("solvers/s2c12.py").read()
parts = re.findall(r'"([A-Za-z0-9+/=]{20,})"', src)
print(len(parts), "literals")
print(len(base64.b64decode("".join(parts))), "bytes")
PY
3 literals
138 bytes
```

The secret is 138 bytes, which is 8 blocks plus 10. That number is the answer to step 4
and the stop condition for step 5, so it is worth having before the attack starts.

```
138 bytes = 8 full blocks (128) + 10 left over
```

### 2. Measure how the ciphertext grows

The oracle pads before it encrypts, so the ciphertext length is always a multiple of 16.
Feed it 0 to 12 bytes and print what comes back.

```
$ python3 - <<'PY'
from solvers import s2c12 as m
prev = len(m.oracle(b""))
print("n  ciphertext bytes")
print(f"0  {prev}")
for n in range(1, 13):
    cur = len(m.oracle(b"A" * n))
    mark = "  <- first jump" if cur > prev else ""
    print(f"{n}  {cur}{mark}")
    prev = cur
PY
n  ciphertext bytes
0  144
1  144
2  144
3  144
4  144
5  144
6  160  <- first jump
7  160
8  160
9  160
10  160
11  160
12  160
```

The output is flat at 144 until your sixth byte in, then 160. A 16-byte step at a
known input length is the block size arriving late: two bytes of that 144 are not
yours to see.

```
input 0..5  -> 144 bytes  (9 blocks, yours + secret + padding)
input 6..   -> 160 bytes  (10 blocks, one more spilled over)
```

### 3. Read the block size off the jump, and check the mode

Two facts, asked for directly instead of eyeballed.

```
$ python3 - <<'PY'
from solvers import s2c12 as m
b, l = m.find_blocksize_and_len()
print("block size", b)
print("secret len", l)
print("ECB", m.is_ecb())
PY
block size 16
secret len 138
ECB True
```

16 matches the jump in step 2. The ECB line is a separate test: feed four identical
16-byte blocks of input and look for four identical blocks in the output. Only a mode
that encrypts each block independently can produce that. CBC with a fixed IV could, so
the honest statement is "ECB or a fixed-IV CBC", and step 5 settles it by working.

### 4. The length trap, and the wrong formula

`144` from step 2 is the tempting answer for the secret length, and it is wrong. The
padding is inside it, so 144 counts the secret plus its padding. The correct length is
the first jump minus the input that caused it, `144 - 6 = 138`.

The wrong length is worth running once, because what it does is instructive: it does not
produce 144 bytes, it produces 139 and stops.

```
$ python3 - <<'PY'
from solvers import s2c12 as m
BS = 16

def attack(secret_len):
    rec = b""
    for i in range(secret_len):
        prefix = b"A" * (BS - 1 - (i % BS))
        blk = i // BS
        target = m.oracle(prefix)[blk*BS:(blk+1)*BS]
        base = prefix + rec[:i]
        match = None
        for b in range(256):
            if m.oracle(base + bytes([b]))[blk*BS:(blk+1)*BS] == target:
                if match is not None:
                    match = None
                    break
                match = b
        if match is None:
            break
        rec += bytes([match])
    return rec

for L in (144, 138):
    got = attack(L)
    print(f"assumed length {L:3d} -> {len(got):3d} bytes, last 4 bytes {got[-4:].hex(' ')}")
PY
assumed length 144 -> 139 bytes, last 4 bytes 6f 69 74 01
assumed length 138 -> 138 bytes, last 4 bytes 6c 6f 69 74
```

Both runs recover the same 138 bytes. The wrong one asks for 6 more and gets one, a
`0x01`, then stops. That extra byte is a padding byte that happened to be the only
candidate that matched, and the loop's ambiguity rule is what saves it: when two
candidate bytes both match the target block, the loop calls it padding and stops
instead of guessing.

```
secret   ...6c 6f 69 74          "loit"
+1 byte  ...6c 6f 69 74 01       a 0x01, not part of the secret
```

Never take `f(0)` as the secret length. Take `f(0) - n_jump`.

### 5. Run the attack

```
$ python3 solvers/s2c12.py
block size : 16
ECB mode   : True
secret len (attack): 138
secret len (truth) : 138
recovered  : 138 bytes
exact match: True
---
Rollin' in my 5.0
With my rag-top down so my hair can blow
The gimuming world of fusion, you can blow my mind
You can make a faith exploit
```

`secret len (truth)` is the length read straight out of the file in step 1. The attack
never sees it; it is printed only so a reader can catch the attack being wrong.

The plaintext reads oddly because the challenge source does. The attack reconstructs it
byte for byte regardless, and `exact match: True` is the whole receipt.

### 6. Second run, same bytes

The oracle's key is random per process, so the ciphertext differs every run. The
plaintext must not.

```
$ for i in 1 2; do python3 solvers/s2c12.py | sha256sum; done
cdf0184c0bbdcde36c021f045fe48e0fa2c291b6895fe1067884040f0eca0178  -
cdf0184c0bbdcde36c021f045fe48e0fa2c291b6895fe1067884040f0eca0178  -
```

Two different keys, one hash. That is what "no randomness in the attack" means: the
keys are what change, and they are not in the output.

## Why it works

ECB has no memory between blocks, so an attacker who controls part of the plaintext can
move any secret byte into the last slot of a block and read it off by encrypting the
256 candidates himself. The key never has to be known. About 35,000 local oracle calls,
no key search.

## Exercise

Change `_KEY` in the solver to a fixed 16 bytes and run step 6 again. The hash does not
move, and the reason is the useful part: the attack does not read the key at any point.
If a fixed key made it faster, it would be because something else in the file is wrong.

## What a defender should do

Never use ECB on plaintext an attacker can influence, and never on a secret that shares a
message with attacker input. Use a randomized mode (CBC with a random IV, or an AEAD such
as AES-GCM or ChaCha20-Poly1305). The property that made this break possible is exactly
the one ECB has and those modes do not.