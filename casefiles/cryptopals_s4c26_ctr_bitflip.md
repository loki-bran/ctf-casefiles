# Cryptopals Set 4, Challenge 26: a string you cannot type, in a message you can edit

Target: the server in `solvers/s4c26.py`. It encrypts `prefix + your input + suffix`
under a fixed AES-CTR key and nonce, and it decrypts any ciphertext you hand back.
Your job is to make it decrypt a message containing `;admin=true`, and you may only
send ciphertext.

Solver: `solvers/s4c26.py`, in this repo. To get the file and the code together:

`git clone https://gitea.com/loki-s3c/ctf-casefiles`

How you run it is step 4, with its output under it. You need `python3` and
`pycryptodome` (`pip install pycryptodome`). Without the second one, steps 3 and 4
fail at the import and say so; steps 1 and 2 still print.

Disclaimer: the bytes below came from a run that repeats byte for byte (step 5 is
that check, printed). I have not watched you run yours. If yours disagrees with
mine, yours is the one I want to hear about.

## What to do

Recover the keystream from a ciphertext whose plaintext you already know, change eleven
bytes at the offset where your input lands, and confirm the server reads
`;admin=true` out of the changed ciphertext.

You have it when the server's decryption line contains `;admin=true`, and you can
show two controls: damage somewhere harmless and the target survives, damage inside
the target and it vanishes. Typing the string through the server comes back as
`admintrue`; that line is there so you can see the sanitizer is real.

## What you have

One line per item, and what each one is for:

- **The server**, `solvers/s4c26.py`: encrypts `prefix + your input + suffix` under a
  fixed key and nonce, and will decrypt any ciphertext you hand back. It is the only
  thing you talk to.
- **A sanitizer**: your input has `;` and `=` deleted before it is encrypted. This is
  the wall. You cannot pass it with typing, so you have to pass it with bytes.
- **The prefix, 32 bytes**: `comment1=cooking%20MCs;userdata=`. You know it character
  for character, which is what makes the keystream recoverable.
- **The suffix**: `;comment2=%20like%20a%20pound%20of%20bacon`. Same reason.
- **Not given**: the key, the nonce, and the ability to send plaintext after
  encryption.

**Words in this file:** ciphertext, plaintext, key, nonce, keystream, XOR, block and
byte are defined in [../GLOSSARY.md](../GLOSSARY.md). If you hit one that is not
there, that is a defect in this repo and I want to know which word.

## In plain words

CTR has no integrity check. It XORs the message against a keystream:

```
ciphertext = plaintext XOR keystream
```

The sanitizer runs on the plaintext, before encryption. It never looks at the
ciphertext. So if you can change the ciphertext, the plaintext changes with it, and
the sanitizer has already finished, or rather it was never asked:

```
your input  : AAAAAAAAAAA         (11 A's, all legal)
what it sends: prefix || AAAAAAAAAAA || suffix
what you got : ct = that XOR keystream

you flip 11 bytes of ct at offset 32:
ct[32..42] = ct[32..42] XOR ("AAAAAAAAAAA" XOR ";admin=true")
                       |
                       v  server decrypts
plaintext   : prefix || ;admin=true || suffix     <- sanitizer never saw it
```

Offset 32 is where your input lands, because the prefix is exactly 32 bytes. XOR is
its own inverse, so the same operation that made the ciphertext moves the plaintext.
Step 3 prints the arithmetic for the first byte.

## Steps

`$` starts a command you type. Unmarked lines under it are the machine's output. A
`c`-tagged box is the target's source quoted. The picture is a drawing.

### 1. Count the prefix before you touch the server

The offset where your input lands is the length of the prefix. It is load-bearing
arithmetic: build the server without the prefix and the break works for a reason that
does not exist in the original.

```
$ python3 - <<'PY'
import re
src = open("solvers/s4c26.py").read()
pre = re.search(r'PREFIX = b"([^"]+)"', src).group(1)
print(len(pre), "prefix bytes")
print(pre)
PY
32 prefix bytes
comment1=cooking%20MCs;userdata=
```

### 2. The wrong move, run once: type the string

Every attempt to get `;admin=true` in through the input dies the same way. Percent
encoding, a Unicode lookalike, two bytes that decode later, a crib drag on the
ciphertext: the server compares nothing, decodes nothing, and strips two characters
before encrypting. Any effort spent on the parser is effort spent on a door that is
not in this building. The door is downstream of the sanitizer.

```
$ python3 - <<'PY'
from solvers import s4c26 as m
print("quote(b';admin=true') =", m.quote(m.TARGET))
PY
quote(b';admin=true') = b'admintrue'
```

That is the line the solver prints at the end of step 4 as `sanitized`, and it is why
step 3 is necessary rather than clever.

### 3. Flip one byte by hand

Send eleven `A`s, because the target is eleven bytes and a same-length input keeps
the edit inside bytes you predicted. The plaintext you sent is fully known, so `ciphertext XOR
known plaintext` is the keystream at those positions. No guessing.

```
$ python3 - <<'PY'
from solvers import s4c26 as m
pad = b"A" * len(m.TARGET)
ct = m.Server().encrypt(pad)
ks0 = ct[32] ^ pad[0]
new = ct[32] ^ (pad[0] ^ m.TARGET[0])
print("ct byte at offset 32 : 0x%02x" % ct[32])
print("keystream there      : 0x%02x" % ks0)
print("xor in               : 0x%02x" % (pad[0] ^ m.TARGET[0]))
print("new pt byte          : %r" % chr(new ^ ks0))
PY
ct byte at offset 32 : 0x3a
keystream there      : 0x7b
xor in               : 0x7a
new pt byte          : ';'
```

The check is one byte: `0x3a XOR 0x7b = 0x41`, the `A` you sent. Then `0x41 XOR
0x7a = 0x3b`, and `0x3b` is `;`. Do that by hand before you believe the row. The same
eleven flips, `A XOR target_byte` at each position, are what step 4 applies.

### 4. Run the solver

```
$ python3 solvers/s4c26.py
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

`contains target:  True` alone is not a check. It is a restatement of the bits you
just flipped, and it would print True if the edit landed at the wrong offset inside a
plaintext that happened to contain the string. The two control lines are the check:
`control noise` flips one bit in the suffix, far from the edit, and the target must
survive; `control damage` flips one bit inside `;admin` and the target must vanish. If
the first came back False, `contains target` would be measuring where the block
boundary landed rather than the edit.

### 5. Second run, same bytes

```
$ for i in 1 2; do python3 solvers/s4c26.py | sha256sum; done
10ff1f393a94d6999a4725d42e768865ac82fecbf89f46c3bd46652e8de8e3ad  -
10ff1f393a94d6999a4725d42e768865ac82fecbf89f46c3bd46652e8de8e3ad  -
```

The key and nonce are fixed in the file, so this is determinism of the whole output,
not just of the attack. If the two lines differ, something in the run, not in the
idea, changed.

## Why this is a design bug and not a crypto bug

AES-CTR is doing exactly what it promises: a stream cipher, no authentication. The bug
is treating XOR-encryption as if it protected the meaning of a field. Any change you
make to ciphertext changes plaintext in the same place, and the sanitizer ran on the
plaintext you did not control.

The rule that falls out: **a parser and a cipher, in that order, is a bug.** Sanitize
the data, then encrypt, then also authenticate, and refuse anything whose tag does not
match. CTR alone gives encryption; it does not give integrity, and this challenge is
the smallest possible proof.

## Reader log

**No outside cold read yet.** The question I would hand a reader, in one line: *at
step 4, what makes `contains target:  True` a check rather than a restatement of the
bits you just flipped?* My own answer is that step 4 alone is not a check, the two
control lines are. If a reader stalls somewhere else, that goes here, quoted.

## Exercise (optional, one real one)

Keep the same server but change the prefix to 33 bytes. Your input now starts
mid-block, at offset 33. Redo the break and say which step needed no change at all and
which one needed a byte of arithmetic. If your first instinct was "the break is
broken", run it first and then read your own answer back.