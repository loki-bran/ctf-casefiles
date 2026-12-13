# S3C18: one function that encrypts and decrypts

## What to do

About fifteen minutes. Build CTR, the mode that turns AES into a stream cipher.

- Write `ctr_crypt(data, key, nonce)`: one function that encrypts and decrypts.
- Decrypt the target with the shipped key and nonce.
- Mind both traps: which end of the counter block the counter sits at, and whether it counts blocks or bytes. Each is one number in the wrong place.
- Nothing here is broken and nothing gets recovered. This is a faithful build.
- Python 3 plus pycryptodome: `pip install pycryptodome`. No build step, no network.
- Run every command from the repo root.

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are the machine's output.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

## What you have

- `solvers/s3c18.py`: the whole mode in one function, `ctr_crypt(data, key,
  nonce)`, plus the target and the key. Every line below came out of it.
- `CIPHERTEXT_B64`: 72 base64 characters, the target.
- `KEY = b"YELLOW SUBMARINE"`: 16 bytes, read off the challenge. This is why your
  run prints the same bytes I do; a key drawn from the machine would change every
  line on this page.
- The counter block line inside `ctr_crypt`: `nonce` as 8 bytes little-endian,
  then the block index as 8 bytes little-endian. Read it twice, both halves
  matter, and the second half counts **blocks**.
- `GLOSSARY.md`, entries **CTR / nonce**, **keystream**, **block cipher vs
  stream cipher**. Where to go if one of those words is the thing that stopped
  you.

## In plain words

CTR never encrypts your data. It encrypts a counter, then XORs the result onto
your data. Decryption is the same call with the same arguments.

```
keystream_i = AES_ECB(key, nonce_le64 || i_le64)      i = block number: 0, 1, 2 ...
ciphertext  = plaintext XOR keystream                 stop when the data stops
```

So there is nothing invertible to do, which means no padding to add and none to
strip, which means the output is exactly as long as the input. What decides
whether you get lyrics or garbage is two numbers: which end of the counter block
the counter sits at, and whether that counter counts blocks or bytes.

## Steps

### 1. Run it

```
$ python3 solvers/s3c18.py
ciphertext : 2fbee76bf9eb16c2afca777a1f33a81bb1874cb5ec4d5bbdaaf63fdacc8b5f384fc1ecb23132542eeffafe45d7d0a4afa0e2d215
plaintext  : Yo, VIP Let's kick it Ice, Ice, baby Ice, Ice, baby 
round-trip : identical (52/52 bytes)
extra      : 50-byte non-aligned message round-trips under nonce=7
```

Five lines. Line 2 is the answer: 52 ASCII bytes, a lyric. Line 3 is one check,
that the recovered plaintext re-encrypts to the same 52 bytes. Line 4 is the
other, a message that does not end on a block edge, which a padded mode could
not produce at that length. Both checks run in the file; neither is a fact I
typed.

### 2. What the counter block actually is

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from Crypto.Cipher import AES
KEY = b"YELLOW SUBMARINE"
aes = AES.new(KEY, AES.MODE_ECB)
for i in range(3):
    block = (0).to_bytes(8, "little") + i.to_bytes(8, "little")
    print("block %d  counter block %s  counter value %d" % (i, block.hex(), int.from_bytes(block[8:], "little")))
PY
block 0  counter block 00000000000000000000000000000000  counter value 0
block 1  counter block 00000000000000000100000000000000  counter value 1
block 2  counter block 00000000000000000200000000000000  counter value 2
```

The counter sits in the last eight bytes and grows from the left, which is what
little-endian means when you read it as hex. Block 2's counter is
`0200000000000000`. Written big-endian it would be `0000000000000002`, which is
the same number and a different AES input, so a different keystream.

### 3. The same ciphertext, one endianness apart

```
$ python3 - <<'PY'
import sys, base64; sys.path.insert(0, "solvers")
import s3c18 as s
from Crypto.Cipher import AES
ct = base64.b64decode(s.CIPHERTEXT_B64)

def ctr_big_endian(data, key, nonce=0):
    aes = AES.new(key, AES.MODE_ECB)
    out = bytearray()
    for i, start in enumerate(range(0, len(data), 16)):
        keystream = aes.encrypt(nonce.to_bytes(8, "big") + i.to_bytes(8, "big"))
        out.extend(b ^ k for b, k in zip(data[start:start + 16], keystream))
    return bytes(out)

print("little-endian plaintext:", repr(s.ctr_crypt(ct, s.KEY)))
print("big-endian plaintext  :", repr(ctr_big_endian(ct, s.KEY)))
PY
little-endian plaintext: b"Yo, VIP Let's kick it Ice, Ice, baby Ice, Ice, baby "
big-endian plaintext  : b"Yo, VIP Let's ki\xdbg\x98[\xdd~g\xae\xef\xb2\x87\x1d\xc2B\x14h\xfe*\x17\xeb\t\xba!\xec\xe4\x86\xed5\xed\x1a\x838\xeae\xa8\xdd"
```

Read the second line closely. The first 16 bytes are **right**, because block 0's
counter is zero either way and zero is zero at both ends. Everything after that
is garbage. This is the exact shape of the bug: it looks like it works.

### 4. No padding, so length is just length

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
import s3c18 as s
msg = b"stream ciphers don't wait for the block to fill up"
print("message length", len(msg))
print("keystream blocks needed", -(-len(msg) // 16))
print("bytes taken from the last keystream block", len(msg) % 16)
print("round-trip identical", s.ctr_crypt(s.ctr_crypt(msg, s.KEY, 7), s.KEY, 7) == msg)
PY
message length 50
keystream blocks needed 4
bytes taken from the last keystream block 2
round-trip identical True
```

50 bytes is 3 whole blocks plus 2 bytes, so the mode asks AES for 4 keystream
blocks and throws away the last 14 bytes of the fourth. A padded mode would have
needed a fifth block to hold the padding, and this one does not have a fifth.

### 5. One function, both directions

```
$ python3 - <<'PY'
import sys, base64; sys.path.insert(0, "solvers")
import s3c18 as s
ct = base64.b64decode(s.CIPHERTEXT_B64)
pt = s.ctr_crypt(ct, s.KEY)
print("decrypt then encrypt returns the ciphertext", s.ctr_crypt(pt, s.KEY) == ct)
print("plaintext bytes", len(pt), "ciphertext bytes", len(ct))
PY
decrypt then encrypt returns the ciphertext True
plaintext bytes 52 ciphertext bytes 52
```

`ctr_crypt` is called twice with the same signature and no flag saying which way
to go. That is not a shortcut, it is the mode: XOR is its own inverse, so the
"decryption" path is the encryption path.

### 6. The wrong move: counting bytes instead of blocks

```
$ python3 - <<'PY'
import sys, base64; sys.path.insert(0, "solvers")
import s3c18 as s
from Crypto.Cipher import AES
ct = base64.b64decode(s.CIPHERTEXT_B64)

def ctr_counting_bytes(data, key, nonce=0):
    aes = AES.new(key, AES.MODE_ECB)
    out = bytearray()
    for start in range(0, len(data), 16):
        keystream = aes.encrypt(nonce.to_bytes(8, "little") + start.to_bytes(8, "little"))
        out.extend(b ^ k for b, k in zip(data[start:start + 16], keystream))
    return bytes(out)

print("byte-counter plaintext:", repr(ctr_counting_bytes(ct, s.KEY)))
print("first byte that differs from the real plaintext", next(i for i in range(52) if ctr_counting_bytes(ct, s.KEY)[i] != s.ctr_crypt(ct, s.KEY)[i]))
PY
byte-counter plaintext: b'Yo, VIP Let\'s ki\x18\xc6"\x8a\x19\xba%\xaa\x19\xca\xc7\x9aB=2\xe8\xbc\x0b1\xa8 \xbd\xdb\x89\xe6\xd3\xc46Rx\x07\xf9FD\x87\xda'
first byte that differs from the real plaintext 16
```

Same key, same ciphertext, same little-endian layout; the only change is that the
counter holds the byte offset `0, 16, 32` instead of the block number `0, 1, 2`.
Block 0 feeds the counter `0` in both versions, which is why byte 16 and not byte
0 is where the two plaintexts part company. If you check only the first block,
this bug is invisible.

### 7. What that means for the next room

```
$ python3 - <<'PY'
import sys, base64; sys.path.insert(0, "solvers")
import s3c18 as s
ct = bytearray(base64.b64decode(s.CIPHERTEXT_B64))
before = s.ctr_crypt(bytes(ct), s.KEY)
ct[10] ^= 0x20
after = s.ctr_crypt(bytes(ct), s.KEY)
print("ciphertext byte 10 flipped by 0x20, no key used")
print("plaintext before:", before.decode())
print("plaintext after :", after.decode())
print("bytes of plaintext changed", sum(1 for a, b in zip(before, after) if a != b))
PY
ciphertext byte 10 flipped by 0x20, no key used
plaintext before: Yo, VIP Let's kick it Ice, Ice, baby Ice, Ice, baby 
plaintext after : Yo, VIP LeT's kick it Ice, Ice, baby Ice, Ice, baby 
bytes of plaintext changed 1
```

One bit changed in the ciphertext, the same bit changed in the decrypted text,
and no key was used to do it. That is not an attack on the cipher; it is the mode
working as designed, and it is the whole reason C19 and C20 exist: if the same
(key, nonce) pair ever encrypts two messages, the keystream is identical and the
two plaintexts XOR to a relation you can read.

### 8. Determinism

```
$ python3 - <<'PY'
import sys, base64, hashlib; sys.path.insert(0, "solvers")
import s3c18 as s
from Crypto.Cipher import AES
ct = base64.b64decode(s.CIPHERTEXT_B64)
ks0 = AES.new(s.KEY, AES.MODE_ECB).encrypt((0).to_bytes(8, "little") + (0).to_bytes(8, "little"))
print("keystream block 0 sha256", hashlib.sha256(ks0).hexdigest()[:16])
print("two runs of the solver agree", s.ctr_crypt(ct, s.KEY) == s.ctr_crypt(ct, s.KEY))
PY
keystream block 0 sha256 eff3a51d06a30c5c
two runs of the solver agree True
```

That sha256 is there so you can check your keystream against mine without diffing
hex by eye. If your counter block is assembled differently, this number moves
even when your plaintext happens to come out right.

## Why it works

AES is a block cipher: it eats 16 bytes and gives back 16 bytes. CTR turns that
into a stream by encrypting values nobody cares about (0, 1, 2, ...) and using
the output as a one-time mask. Nothing about the data enters the block cipher, so
the data has no shape for the cipher to preserve, which is why there is nothing
to pad and nothing to invert.

The counter block is the entire design surface. Nonce first or counter first
decides which bytes move; little or big endian decides what AES sees; blocks or
bytes decides how fast they move. This challenge fixes all three, and step 3 and
step 6 show what each of two of them does when you get it wrong.

## What this does not prove

- It recovers no key and breaks nothing. This is a build.
- It says nothing about reuse. Same (key, nonce), two messages, and the keystream
  repeats; that is C19, and C20 takes it to 5015 of 5089 characters. Not built
  here.
- Step 7 shows the mask moves with the data. It does not measure how far a
  message can be steered; C26 is where a whole block gets chosen.
- One key, one nonce, one 16-byte block. Nothing here speaks to a 96-bit nonce
  variant or to what a random nonce should be.

## Exercise

In step 6, change `nonce=0` to `nonce=1` in the byte-counter function and run it
again. Before you look at the output, answer in one sentence: why was block 0 the
only block where the byte-counter bug stayed hidden?

## Reader log

**Converted 2026-11-15.** The old file had no `## What to do`, no legend, and one
`## Reproduce this` block; its eight steps now come from commands that were run
here, output pasted from the run. No outside read of this shape yet.

**A number that was wrong until this conversion.** Line 4 of step 1 used to print
`49-byte non-aligned message` for a string that is 50 bytes. The count now comes
from `len(msg)` in the solver, so it cannot drift from the string again. Nothing
downstream depended on it, which is exactly why it survived: a wrong number in a
decoy line is invisible.

If you get stuck, the line you stopped on is worth more to me than a compliment.
It is the only thing that tells me where this page fails.