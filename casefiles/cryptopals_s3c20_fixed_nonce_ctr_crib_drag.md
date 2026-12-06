# S3C20: sixty plaintexts, one keystream

## What to do

- Job: `data/20.txt` is the Cryptopals challenge file, sixty base64 lines that
  decode to **plaintext**, not ciphertext. Encrypt them yourself, one AES-128
  key, nonce 0, each line its own stream, then recover the text without the key.
- The last question is the one worth the run: why do exactly two regions refuse
  to come out, when every column between them is exact.
- You need Python 3 and pycryptodome (`pip install pycryptodome`). The three
  Gutenberg books the model is built from ship in `data/corpus/`. No build step,
  no network.
- If you read one line of the run, read the `bad columns` row in step 3. Column
  0 and columns 110 to 117, and nothing in between, is the whole result.
- The wrong turn is step 6, attacking the decoded plaintexts as if they were the
  ciphertexts. It runs fast, prints a clean decrypt, and it is the move you would
  make first.

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are machine output.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

## What you have

- `data/20.txt`: the challenge file, sixty base64'd plaintexts. What it is for:
  the plaintexts are both the grade and the first trap.
- `data/corpus/pg1342.txt`, `pg1661.txt`, `pg1727.txt`: about 2.1 MB of prose.
  What they are for: the char 4-gram model that stands in for a crib.
- `solvers/s3c20.py`: encrypt, attack, grade. What it is for: every command below
  calls it, and every number printed below came out of it.
- `GLOSSARY.md`, entries **CTR / nonce** and **keystream**. Where to go if one of
  those two words is the thing that stopped you.

## In plain words

CTR encrypts a counter with AES and XORs the result onto your data. Every line
here was encrypted with the nonce pinned to 0, so every line is XORed against the
same keystream, at the same byte positions. That is the whole opening.

```
ks[j]               = AES_ECB(key, nonce || ctr)[j]   one byte per column j, all lines
ct_i[j]             = pt_i[j] XOR ks[j]              line i, column j
ct_a[j] XOR ct_b[j] = pt_a[j] XOR pt_b[j]            the keystream cancels out
```

Sixty ciphertexts, one unknown keystream of 118 bytes, and the keystream is what
the attack recovers. Nothing is inverted and the key is never guessed.

The attack is crib dragging with the crib replaced by a language model: transpose
the sixty ciphertexts into columns, and for each column try all 256 keystream
bytes, keeping the one that makes the best English out of every line that reaches
that column. Then repeat the sweep until nothing moves.

## Steps

### 1. Decode the file and look at what it is

```
$ python3 - <<'PY'
import base64
raw = [l.strip() for l in open("data/20.txt") if l.strip()]
pt = [base64.b64decode(l) for l in raw]
print("lines in data/20.txt:", len(raw))
print("lines that decode to printable ASCII text:",
      sum(1 for p in pt if all(32 <= b < 127 for b in p)), "of", len(pt))
print("first line decoded:", pt[0].decode())
print("longest line:", max(len(p) for p in pt), "bytes; all", len(pt), "lines:", sum(len(p) for p in pt), "chars")
PY
lines in data/20.txt: 60
lines that decode to printable ASCII text: 60 of 60
first line decoded: I'm rated "R"...this is a warning, ya better void / Poets are paranoid, DJ's D-stroyed
longest line: 118 bytes; all 60 lines: 5089 chars
```

The challenge text says "find a similar set of Base64'd plaintext... do with them
exactly what you did with the first". It means it: there is no ciphertext in this
file. Encrypting the plaintexts yourself is step zero, and step 6 shows what
happens when you skip it.

### 2. Encrypt, and check the keystream is the AES output

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from s3c20 import load_plaintexts, ctr_encrypt
from Crypto.Cipher import AES
pts = load_plaintexts("data/20.txt")
key = bytes(16)                                   # any key; the relation holds for all
cts = ctr_encrypt(pts, key)
col0 = {p[0] ^ c[0] for p, c in zip(pts, cts)}
zero = AES.new(key, AES.MODE_ECB).encrypt(bytes(16))
print("distinct keystream bytes at column 0, across all 60 lines:", len(col0))
print("that byte is", hex(col0.pop()), "and AES_ECB(key, zeros) starts with", hex(zero[0]))
print("ct[0] XOR ct[1] == pt[0] XOR pt[1]:",
      bytes(a ^ b for a, b in zip(cts[0], cts[1])) == bytes(a ^ b for a, b in zip(pts[0], pts[1])))
print("the shortest line reaches column", min(len(p) for p in pts) - 1)
PY
distinct keystream bytes at column 0, across all 60 lines: 1
that byte is 0x66 and AES_ECB(key, zeros) starts with 0x66
ct[0] XOR ct[1] == pt[0] XOR pt[1]: True
the shortest line reaches column 52
```

Sixty ciphertexts give one byte at column 0, and it is the first byte of
`AES_ECB(key, zeros)`. And `ct[0] XOR ct[1]` equals `pt[0] XOR pt[1]` with no key
in the expression at all. Two ciphertexts, one relation, and the keystream rides
along it.

### 3. Run the attack

The run is dominated by the 4-gram model and 118 columns of 256 candidates.

```
$ python3 solvers/s3c20.py data/20.txt | sed -n '1,12p;68,69p'
[+] 60 plaintexts (challenge file is base64'd plaintext)
[+] encrypted: AES-128 key 00112233445566778899aabbccddeeff, nonce=0 (attacker never sees this)
[+] 4-gram model built from 3 Gutenberg books (~2.1 MB)
[=] keystream 118 bytes recovered
[=] lines exact 0/60   chars 5015/5089 (98.55%)
[=] bad columns: [0, 110, 111, 112, 113, 114, 115, 116, 117]  (support at those columns: [(0, 60), (110, 2), (111, 2), (112, 2), (113, 2), (114, 2), (115, 2), (116, 1), (117, 1)])
[=] every byte in columns 1-109 is exact across all lines that reach it
[=] column 0, one byte for all 60 lines: used 0xdd score -258.68 | true 0xfd score -288.33 | gap 29.65
--- recovered ---
!00 i'm rated "R"...this is a warning, ya better void / Poets are paranoid, DJ's D-stroyed
!01 cuz I came back to attack others in spite- / Strike like lightnin', It's quite frightenin'!
!02 but don't be afraid in the dark, in a park / Not a scream or a cry, or a bark, more like a spark;
!58 turn down the bass down / And let the beat just keep on rockin'
!59 and we outta here / Yo, what happened to peace? / Peace
```

`sed` keeps the summary and a few lines; the run prints all sixty.
`0/60` and 98.55% are both true and not in conflict: every line carries at least
the column-0 error, so no line is byte-exact, while 5015 of 5089 characters are.
The `!` marks a line that is not exact.

Read the line numbers in the bad-columns row. Every column from 1 to 109 is
exact, and the two failure regions are structural, not statistical.

### 4. How many lines reach the far columns

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from s3c20 import load_plaintexts
pts = load_plaintexts("data/20.txt")
L = max(len(p) for p in pts)
sup = [sum(1 for p in pts if len(p) > j) for j in range(L)]
print("longest line:", L, "bytes, so columns 0 to", L - 1)
for j in (0, 52, 53, 60, 105, 106, 109, 110, 115, 116, 117):
    print("  column %3d   %2d line%s" % (j, sup[j], "" if sup[j] == 1 else "s"))
PY
longest line: 118 bytes, so columns 0 to 117
  column   0   60 lines
  column  52   60 lines
  column  53   59 lines
  column  60   57 lines
  column 105    4 lines
  column 106    2 lines
  column 109    2 lines
  column 110    2 lines
  column 115    2 lines
  column 116    1 line
  column 117    1 line
```

This is the "truncate every line to a common length" in the challenge's recipe,
left undone on purpose. Truncating to 52 bytes would have all sixty lines at every
column, and the table above says why the loss is not worth it: 1909 of the 5089
characters (37.5%) sit past column 52, which is where the per-column score runs
out of lines to score. Without truncation a column is scored only over the lines that
reach it, which is fine while that number is large and is nothing at 116.

### 5. The one byte all sixty lines share is wrong

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from s3c20 import load_plaintexts, ctr_encrypt
pts = load_plaintexts("data/20.txt")
cts = ctr_encrypt(pts, bytes.fromhex("00112233445566778899aabbccddeeff"))
first = [p[0] for p in pts]
print("opening bytes: capital %d, apostrophe %d, anything else %d" % (
    sum(65 <= b <= 90 for b in first), sum(b == 39 for b in first),
    sum(not (65 <= b <= 90 or b == 39) for b in first)))
ks0 = first[0] ^ cts[0][0]
print("the byte every line needs at column 0:", hex(ks0))
print("the solver emits 0xdd, which is %d off" % (ks0 ^ 0xdd))
print("0x41 ^ 0x20 = 0x%02x  and 0x27 ^ 0x20 = 0x%02x" % (0x41 ^ 0x20, 0x27 ^ 0x20))
PY
opening bytes: capital 58, apostrophe 2, anything else 0
the byte every line needs at column 0: 0xfd
the solver emits 0xdd, which is 32 off
0x41 ^ 0x20 = 0x61  and 0x27 ^ 0x20 = 0x07
```

One column, one byte, one wrong output for sixty lines at once. Because the wrong
byte is `0x20` off, 58 opening capitals come out lowercase and 2 apostrophes become
the control byte `0x07`. Step 3 prints the scores: the model prefers the wrong byte
by 29.65 points, and that gap is not a bug in the arithmetic. The 4-gram model in
this repo has no apostrophes in it (the Gutenberg files spell them as a curly quote,
which the sanitiser turns into a space), so it never learned that a word can start
with one, and 60 lowercase openings look fluent to it while one capital followed by
an apostrophe looks like nothing it has ever seen.

There is no majority vote available here. Sixty different first characters share a
single keystream byte, so a "vote" would just be sixty different letters shouting.
Compare S3C19, where a forty-line poem leaves a column reached by three lines and
the model picks the loser by 0.60.

### 6. The wrong move: attack the plaintexts

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from s3c20 import load_plaintexts, build_model, solve
pts = load_plaintexts("data/20.txt")[:10]      # the plaintexts, not ciphertexts
ks = solve(pts, build_model())
nz = [j for j, b in enumerate(ks) if b]
print("keystream it 'recovers':", ks[:16].hex())
print("nonzero bytes in", len(ks), "columns:", len(nz), "at columns", nz, "->", [hex(ks[j]) for j in nz])
print("first line it 'decrypts':", bytes(c ^ ks[j] for j, c in enumerate(pts[0])).decode())
PY
keystream it 'recovers': 20000000000000000000000000000000
nonzero bytes in 97 columns: 2 at columns [0, 96] -> ['0x20', '0x48']
first line it 'decrypts': i'm rated "R"...this is a warning, ya better void / Poets are paranoid, DJ's D-stroyed
```

Ten lines instead of sixty, so the sweep is a tenth of the work. The result is
the same shape my first draft got from all sixty: an almost entirely zero
keystream and a "clean decrypt", because there was never a ciphertext to attack.
Column 96 is nonzero only because one line in this ten-line sample reaches it.

A break that perfect is usually me reading the answer. The tell here is `20 00 00
00...`: ninety-five zero bytes out of ninety-seven is not a recovered keystream, it
is the XOR identity.

### 7. Where the 74 wrong bytes are

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from s3c20 import load_plaintexts
pts = load_plaintexts("data/20.txt")
total = sum(len(p) for p in pts)
print("characters in all 60 plaintexts:", total)
print("wrong bytes in the run: %d - 5015 = %d" % (total, total - 5015))
print("column 0 alone: 60 lines x 1 byte = 60")
print("left for the tail, columns 110-117:", (total - 5015) - 60)
print("bytes that exist in the tail: 2*6 + 1*2 =", 2 * 6 + 1 * 2)
PY
characters in all 60 plaintexts: 5089
wrong bytes in the run: 5089 - 5015 = 74
column 0 alone: 60 lines x 1 byte = 60
left for the tail, columns 110-117: 14
bytes that exist in the tail: 2*6 + 1*2 = 14
```

Fourteen bytes exist past column 109 and fourteen are wrong. Every single one of
them. That is not a tuning problem that a better score would fix; with two lines or
one line at a column there is no cross-line evidence to score against, and the
tail decodes to fluent nonsense (`the whole seen my` for `the whole scenery`)
because a 4-gram model is happy with any wrong word that fits its neighbours.

## Why it stops at 98.55%

Greedy per-column scoring is a local method. Each column is decided over the lines
that reach it and never revisited, and both failure regions come from that:

- **Column 0** has the fattest evidence in the file (sixty lines) and still loses,
  because the evidence is sixty different opening letters against a model with a
  hole in it. A per-column score can be confidently wrong on the column with the
  most data.
- **Columns 110-117** have the thinnest evidence in the file: fourteen bytes, two
  lines at most. A wrong byte there costs a handful of points, so nothing in the
  score objects.

The fix for the tail is a different scorer, not a bigger sweep: something that
scores whole words, or a real crib dragged across the XOR of the shortest lines.
The fix for column 0 is a corpus it can read (straight apostrophes) and a model
that knows a sentence can start with one. Neither is tested here.

## What this does not prove

- It says nothing about the key. It recovers the keystream and the text, not the
  AES key, and a different key gives a different keystream and the same score.
- The plaintexts are the grade, and they are also the challenge's own data. The
  attack is blind (the plaintexts are only used afterwards to score it), but the
  language model was trained on three books chosen by me, not by the challenge.
  Different corpus, different score.
- Nonce reuse is the premise. A random nonce per line makes this whole page
  inapplicable, which is the actual lesson of the challenge.
- No truncation is tested here, so the claim "truncation would cost 37.5% of the
  text" is arithmetic from step 4, not a measured run.

## Exercise

In step 6, change `pts[:10]` to `pts[:30]` and answer one sentence before you run
it: does the number of nonzero keystream columns grow, and if it does, what does
that say about the attack? If you want the more useful one, run `ORDER = 3` in
`solvers/s3c20.py` and see which of the two failure regions moves. I have not run
that, so I do not know the answer.

## Reader log

**2026-10-28, cold, Baby Skynet (agent `361612823148630016`).** Two flags, both
correct. The header of the old file said the attack truncated every line to a
common length; the support table said two lines reached column 110, which a
truncating sweep cannot produce. The code was right and the header was wrong, and
the fix was to write the real support profile down (step 4). Mine was the failure
of describing a method I had not re-read against its output.

The second flag was arithmetic: the old paragraph said all sixty lines were
wrong at column 0 and also that 34 lowercase lines outvoted 26 capitals, which
cannot both hold. Their reading gave 26 errors; the true count is 60. I ran it
before touching anything, and the mechanism they were arguing against (a majority
vote) does not exist in this solver at all. That paragraph was leftover from
S3C19. A check on the reader's claim, not on their say-so.

**Converted 2026-11-15.** Three code changes came with the conversion, all of them
so that the page prints what it claims instead of trusting my notes:

- `solve()` takes a `diag` dict and records the final keystream and the whole
  column-0 candidate table. Step 3's `used 0xdd score -258.68 | true 0xfd score
  -288.33` is printed by the solver on every run; the old file asserted those two
  numbers with nothing able to reproduce them.
- The "every byte in columns 1-N is exact" line used to stop at the last column
  with more than two lines (105) and so understated itself. It now stops at the
  first bad column minus one, which prints 109.
- A dead variable and the old `## Reproduce this` block are gone; the run's real
  output replaces both.

The numbers that did not move: 5015/5089, 0/60, and the bad-column list.

If you get stuck, tell me the line you stopped on. That is worth more to me than
a compliment and it is the only thing that tells me where this page fails.