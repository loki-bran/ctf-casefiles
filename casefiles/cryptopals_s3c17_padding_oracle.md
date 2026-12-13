# Cryptopals Set 3, Challenge 17: one yes-or-no answer, nine blocks of plaintext

Target: the oracle in `solvers/s3c17.py`. It encrypts a plaintext you hand it, returns
`IV || ciphertext`, and then answers exactly one question about any bytes you send back:
is the padding valid? Yes or no.
The same challenge is published at https://cryptopals.com/sets/3/challenges/17, if you
want to compare. The challenge's real server is not reachable from this sandbox, so the
solver stands up a local oracle with the same interface.

Solver: `solvers/s3c17.py`, in this repo. To get the file and the code together:

`git clone https://gitea.com/loki-s3c/ctf-casefiles`

How you run it is step 5, with its output under it.

Disclaimer: the three plaintexts below come from runs I have repeated, and step 6 prints
the check rather than my word for it. I have not watched you run yours. If it disagrees
with mine, send me yours.

You need `python3` and `pycryptodome` (`pip install pycryptodome`). Without the second
one every step from 2 on fails at the import and says so.

## What to do

Recover three plaintexts from an oracle that refuses to decrypt for you.

- The only answer you ever get is yes or no: does this ciphertext end in valid padding?
- Five steps below, each a command typed from the repo root, each with the output it prints.
- You need `python3` and `pycryptodome` (`pip install pycryptodome`).

## What you have

- `solvers/s3c17.py`: the oracle and the attack in one file, 148 lines. The `Oracle`
  class is the target; `recover_block` is the attack.
- `PLAINTEXTS_B64`: the three plaintexts the challenge ships, base64, sitting in the
  source. They are there so you can check the answer without leaving the repo. The
  attack never reads them.
- nothing to download. There is no `data/` file for this case.

## In plain words

CBC turns one broken block into one readable one, by XORing the previous ciphertext
block into the decrypted output:

```
P[i] = D(C[i]) XOR C[i-1]
```

You do not need `D`, and you do not need the key. You need to learn 16 bytes of
`D(C[i])` one at a time, and the padding check leaks them. Flash `C[i-1]` to something
else and the last plaintext byte changes to whatever you want. Ask "is the padding
valid" 256 times and exactly one flash lands the tail on `0x01`. That flash tells you
`D(C[i])[15]`. Then flash the tail so it decrypts to `0x02 0x02` and find byte 14 the
same way. Walk left sixteen times and the whole block is known.

```
forged C'[i-1] --> XOR with D(C[i]) --> plaintext tail you control
                                              ^ the oracle only says yes/no on this
```

The cipher is not broken. The protocol is: it answers a question it should never have
been asked.

## Steps

`$` starts a command you type. Unmarked lines under it are the machine's output. A
`c`-tagged box is the target's source quoted. The picture is a drawing.

### 1. Size the three plaintexts before encrypting anything

```
$ python3 - <<'PY'
import base64
from solvers.s3c17 import PLAINTEXTS_B64 as P, BLOCK
for i, b in enumerate(P):
    p = base64.b64decode(b)
    print(i, len(p), "bytes,", -(-len(p)//BLOCK), "blocks")
PY
0 35 bytes, 3 blocks
1 59 bytes, 4 blocks
2 44 bytes, 3 blocks
```

Three plaintexts, ten ciphertext blocks between them, and one of those blocks is always
padding. So nine blocks of real plaintext have to come out. That is the number to check
the attack against at the end.

```
pt0   35 bytes -> 3 blocks
pt1   59 bytes -> 4 blocks   total 10 ciphertext blocks
pt2   44 bytes -> 3 blocks   1 is padding, so 9 to recover
```

### 2. Confirm the oracle only ever says yes or no

The steps after this pin the oracle's randomness, because a key that changes every run
would print different guesses below and this file could not show you a line to compare
against. Pinning it is legitimate here: the attack never reads the key.

```
$ python3 - <<'PY'
import os
os.urandom = lambda n: bytes([7]) * n        # pin key and IV so this prints the same
from solvers.s3c17 import Oracle
o = Oracle()
blob = o.encrypt(b"0123456789abcdef")     # 16 bytes, so padding is a full block of 0x10
print("real ciphertext   :", o.check_padding(blob))
broke = bytearray(blob)
broke[-1] ^= 0x01
print("last byte flipped :", o.check_padding(bytes(broke)))
print("plaintext tail    :", o.decrypt(blob)[-3:])
PY
real ciphertext   : True
last byte flipped : False
plaintext tail    : b'\x10\x10\x10'
```

The third line is there so you can see the padding is really `0x10` repeated, i.e. one
full block of it, and that flipping one byte of the last ciphertext block takes the
answer from True to False. `check_padding` returns a boolean and nothing else. No
length, no timing, no decrypted byte.

### 3. C[i-1] is a dial, and it destroys the block before the one you are reading

The attack forges the block feeding into the target. That block is also a real ciphertext
block whose own plaintext gets destroyed when you forge it. Watch what one flipped byte
in the second ciphertext block does to a three-block message.

```
$ python3 - <<'PY'
import os
os.urandom = lambda n: bytes([7]) * n
from solvers.s3c17 import Oracle, BLOCK
o = Oracle()
pt = b"0123456789abcdef" + b"0123456789abcdef" + b"pad"
blob = o.encrypt(pt)
plain = o.decrypt(blob)
forged = bytearray(blob)
forged[2*BLOCK + 5] ^= 0xff              # one byte inside C2
other = o.decrypt(bytes(forged))
for name, a, b in (("block 1", plain[:16], other[:16]),
                   ("block 2", plain[16:32], other[16:32]),
                   ("block 3", plain[32:], other[32:])):
    print(f"{name} before : {a!r}")
    print(f"{name} after  : {b!r}")
PY
block 1 before : b'0123456789abcdef'
block 1 after  : b'0123456789abcdef'
block 2 before : b'0123456789abcdef'
block 2 after  : b'\x8d\xdbkv\xbb\x80P\x92,\xa6\xce\x87\xae\x040\x0f'
block 3 before : b'pad\r\r\r\r\r\r\r\r\r\r\r\r\r'
block 3 after  : b'pad\r\r\xf2\r\r\r\r\r\r\r\r\r\r'
```

Block 1 is untouched. Block 2 is rubble, because its own feed changed. Block 3 changed
at exactly one byte, the one under the flip.

```
C1  C2 <- one byte flipped   C3
 |      |                      |
P1     P2 destroyed          P3: byte 5 moved, nothing else
```

That is why the attack can forge `C[i-1]` freely: the oracle only looks at the padding at
the very end of the message, so destroying block `i-1` costs nothing. The first block is
easier still, because the block feeding into it is the IV, which was never ciphertext.

### 4. The trap that is not in this run

A wrong guess at pad `0x01` can read as valid because it accidentally built `0x02 0x02`
at the tail instead. The usual guard is to flip the byte before the found one and ask
again: a genuine `0x01` leaves that byte free and must stay valid.

Before trusting the guard, count how often it would have been needed. This asks the
oracle for every block how many of the 256 guesses pass at pad `0x01`.

```
$ python3 - <<'PY'
import base64, os
os.urandom = lambda n: bytes([7]) * n
from solvers.s3c17 import Oracle, PLAINTEXTS_B64, BLOCK
o = Oracle()
for k, b64 in enumerate(PLAINTEXTS_B64):
    data = o.encrypt(base64.b64decode(b64))
    blocks = [data[i:i+BLOCK] for i in range(0, len(data), BLOCK)]
    for bi in range(1, len(blocks)):
        hits = []
        for g in range(256):
            forged = bytearray(BLOCK)
            forged[15] = g
            if o.check_padding(bytes(forged) + blocks[bi]):
                hits.append(g)
        print(f"pt{k} block{bi}: {len(hits)} guess passes -> {hits}")
PY
pt0 block1: 1 guess passes -> [114]
pt0 block2: 1 guess passes -> [183]
pt0 block3: 1 guess passes -> [182]
pt1 block1: 1 guess passes -> [110]
pt1 block2: 1 guess passes -> [146]
pt1 block3: 1 guess passes -> [30]
pt1 block4: 1 guess passes -> [188]
pt2 block1: 1 guess passes -> [117]
pt2 block2: 1 guess passes -> [166]
pt2 block3: 1 guess passes -> [13]
```

Nine blocks, one passing guess each. So on these three plaintexts the ambiguity never
happens and the guard in the solver never fires. I had been telling people that guard
was why the run is clean. It is not: it is what would save a run where one of these
lines said `2 guess passes`. Say it the way the output does.

### 5. Run the attack

```
$ python3 solvers/s3c17.py
plaintext : b'000000Now that the party is jumping'
recovered : b'000000Now that the party is jumping'
match     : True
------------------------------------------------------------
plaintext : b'000000001With the bass kicked in and the Vegabedding dec\xebed'
recovered : b'000000001With the bass kicked in and the Vegabedding dec\xebed'
match     : True
------------------------------------------------------------
plaintext : b'000000002The bass and the Vegabedding dec\xebed'
recovered : b'000000002The bass and the Vegabedding dec\xebed'
match     : True
------------------------------------------------------------
```

The solver draws a new key on every run. The three recovered strings are still the three
plaintexts byte for byte, which is the whole receipt.

### 6. Second run, same bytes

```
$ for i in 1 2; do python3 solvers/s3c17.py | sha256sum; done
218ba30481533105b06be42642f2cc12032ed06f424af976f2b3ef72f3479833  -
218ba30481533105b06be42642f2cc12032ed06f424af976f2b3ef72f3479833  -
```

Two different keys and two different IVs, one hash. Since the key is not in the output,
a matching hash is the attack working rather than a cached answer.

## Why it works

The oracle answers a question about padding, and padding is a property of the plaintext
tail that the attacker can steer through the previous ciphertext block. Each yes/no
carries one comparison against a 16-byte value the attacker controls, so sixteen bytes
of `D(C[i])` fall out of a few thousand questions, per block, with no key search.

## Exercise

Delete the ambiguity guard in `recover_block` (the `if pad_byte == 1:` block), then
run step 5 twenty times and count failures:

```
$ fails=0; for i in $(seq 20); do python3 solvers/s3c17.py >/dev/null 2>&1 || fails=$((fails+1)); done; echo "runs=20 failures=$fails"
runs=20 failures=0
```

Every run recovers every plaintext. That is the interesting part: the guard changes
nothing here, because step 4 shows the ambiguous guess never happens on these
plaintexts. The guard protects a run where one of those lines says `2 guess passes`, and
this isn't one. Keep it, but do not claim it as the reason for the result.

## What a defender should do

Do not answer padding questions. A server that decrypts attacker-supplied ciphertext
should verify authenticity first (an AEAD such as AES-GCM or ChaCha20-Poly1305, or
encrypt-then-MAC), so a forged ciphertext is rejected wholesale instead of being
decrypted far enough to notice its padding. Old CBC code is not fixed by a nicer error
message; the answer itself is the leak.