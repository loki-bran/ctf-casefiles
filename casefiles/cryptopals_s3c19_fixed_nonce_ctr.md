# S3C19: forty lines, one keystream

## What to do

- Job: forty lines of a poem, one AES key, the nonce left at 0, every line its
  own stream. Recover as much of the poem as the ciphertext allows, then say why
  the last columns of the longest lines refuse to come out.
- One file runs it: `solvers/s3c19.py`. Step 1 prints the score one fresh key got,
  then the line saying two fresh keys scored the same.
- Predict before you pin the seed: a fresh random key should score worse, the
  same, or better than 37 of 40 byte-exact? Step 1 prints the number to check
  your guess against; step 8 shows the key does not set it.
- The misses show in step 2 with no tooling: line 5 prints `hia` for `head`, line
  28 drops a comma, line 38 prints `xu6n` for `turn`. Step 6 measures all three.
- Stop on step 5. At column 33 only three of the forty lines still have a byte,
  the top two candidates sit 0.60 apart, and the solver takes the wrong one. A
  score with three samples is a guess with extra steps.
- You need `python3` and pycryptodome (`pip install pycryptodome`); without it the
  script stops at its AES import and says so. No build step, no network.
- Both wordlists resolve from the repo root: `data/words10k.txt` for the bigram
  model, `data/words_alpha.txt` for the prefix bonus.
- `S3C19_SEED` pins the AES key, the only reason the bytes below reproduce for
  you. Unset, every run draws a fresh key.

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are machine output.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

## What you have

- `solvers/s3c19.py`: the attack, the forty base64 lines, and `ctr_crypt` (the
  CTR mode from S3C18). Every line printed below came out of this file.
- `data/words10k.txt`: English word frequencies, which is where the bigram model
  comes from. `data/words_alpha.txt`: 370k words, used for the prefix bonus.
  Both resolve from the repo root, not from a path on my disk; the old version of
  this file had absolute paths and failed on any other machine.
- `S3C19_SEED`: an environment variable. Set it and the AES key is derived from
  that string instead of drawn at random, which is the only reason the lines
  below print the same bytes for you. Unset, the run is the challenge's: fresh
  random key every time.
- `GLOSSARY.md`, entries **CTR / nonce** and **keystream**. Where to go if one of
  those words is what stopped you.

## In plain words

CTR encrypts a counter and XORs the result onto your data. Every line here was
encrypted with nonce 0, so every line is XORed against the same keystream, at the
same byte positions.

```
ks[j]            = AES_ECB(key, 8 zero bytes || j/16)   one byte per column j, shared
ct_i[j]          = pt_i[j] XOR ks[j]                    line i, column j
ct_a[j] XOR ct_b[j] = pt_a[j] XOR pt_b[j]               the keystream cancels
```

Forty ciphertexts, one unknown keystream, and the keystream is what the attack
recovers. Nothing is inverted and the key is never guessed.

## Steps

### 1. Run it the way the challenge does it

```
$ python3 solvers/s3c19.py | sed -n '1p;$p'
run 1: 37/40 byte-exact, all readable=True
DETERMINISTIC: 37/40 byte-exact on both fresh keys; every line readable.
```

Two lines only, because the forty-line table changes with the key. That is the
whole claim in one shot: the same score with a different key, twice.

### 2. Pin the key and read all forty lines

```
$ S3C19_SEED=1 python3 solvers/s3c19.py
run 1: 37/40 byte-exact, all readable=True
 1 | I have met them at close of day
 2 | Coming with vivid faces
 3 | From counter or desk among grey
 4 | Eighteenth-century houses.
 5 | I have passed with a nod of the hia
 6 | Or polite meaningless words,
 7 | Or have lingered awhile and said
 8 | Polite meaningless words,
 9 | And thought before I had done
10 | Of a mocking tale or a gibe
11 | To please a companion
12 | Around the fire at the club,
13 | Being certain that they and I
14 | But lived where motley is worn:
15 | All changed, changed utterly:
16 | A terrible beauty is born.
17 | That woman's days were spent
18 | In ignorant good will,
19 | Her nights in argument
20 | Until her voice grew shrill.
21 | What voice more sweet than hers
22 | When young and beautiful,
23 | She rode to harriers?
24 | This man had kept a school
25 | And rode our winged horse.
26 | This other his helper and friend
27 | Was coming into his force;
28 | He might have won fame in the end
29 | So sensitive his nature seemed,
30 | So daring and sweet his thought.
31 | This other man I had dreamed
32 | A drunken, vain-glorious lout.
33 | He had done most bitter wrong
34 | To some who are near the heart,
35 | Yet I number him in the song;
36 | He, too, has resigned his part
37 | In the casual comedy;
38 | He, too, has been changed in his xu6n
39 | Transformed utterly:
40 | A terrible beauty is born.
run 2: 37/40 byte-exact, all readable=True

DETERMINISTIC: 37/40 byte-exact on both fresh keys; every line readable.
```

Line 5, line 28 and line 38 are the misses, and you can see where: `hia` for
`head`, a comma dropped on 28, `xu6n` for `turn` on 38. Thirty-seven of
forty are byte-exact and every line is readable English.

### 3. Prove they really share one keystream

```
$ python3 - <<'PY'
import sys, base64; sys.path.insert(0, "solvers")
from s3c19 import ctr_crypt, B64_LINES
pts = [base64.b64decode(l) for l in B64_LINES]
key = bytes(16)
cts = [ctr_crypt(p, key) for p in pts]
col0 = {c[0] ^ p[0] for c, p in zip(cts, pts)}
from Crypto.Cipher import AES
zero = AES.new(key, AES.MODE_ECB).encrypt(bytes(16))
print("distinct keystream bytes at column 0, across all 40 lines:", len(col0))
print("that byte is", hex(col0.pop()), "and AES of the zero counter block starts", hex(zero[0]))
print("ct[1] XOR ct[2] == pt[1] XOR pt[2]:",
      bytes(a ^ b for a, b in zip(cts[0], cts[1])) == bytes(a ^ b for a, b in zip(pts[0], pts[1])))
print("ct[1] XOR ct[2] is", repr(bytes(a ^ b for a, b in zip(cts[0], cts[1]))))
PY
distinct keystream bytes at column 0, across all 40 lines: 1
that byte is 0x66 and AES of the zero counter block starts 0x66
ct[1] XOR ct[2] == pt[1] XOR pt[2]: True
ct[1] XOR ct[2] is b'\nO\x05\x08\x18\x02\x00\x1a\x0c\x00HT\x1e\x0c\x1bI\x05TF\x02\x0f\n\x00'
```

All forty lines give one byte at column 0, and it is the first byte of
`AES_ECB(key, zeros)`: the keystream is the AES output, not anything derived from
the text. And `ct[1] XOR ct[2]` equals `pt[1] XOR pt[2]` with no key anywhere in
the expression. Two ciphertexts, one relation, and a crib moves straight along it.

### 4. Where the samples run out

```
$ python3 - <<'PY'
import sys, base64; sys.path.insert(0, "solvers")
from s3c19 import B64_LINES
pts = [base64.b64decode(l) for l in B64_LINES]
print("columns 30 to %d: how many of the 40 lines still have a byte there" % (max(len(p) for p in pts) - 1))
for j in range(30, max(len(p) for p in pts)):
    n = sum(1 for p in pts if len(p) > j)
    print("  column %2d   %2d line%s" % (j, n, "" if n == 1 else "s"))
PY
columns 30 to 37: how many of the 40 lines still have a byte there
  column 30   12 lines
  column 31    6 lines
  column 32    3 lines
  column 33    3 lines
  column 34    2 lines
  column 35    2 lines
  column 36    1 line
  column 37    1 line
```

Column 33 is reached by three lines, column 37 by one. A per-column score with one
sample is guessing with extra steps, so the far columns are where any error lands.

### 5. The score at column 33, printed whole

```
$ S3C19_SEED=1 python3 - <<'PY'
import sys, base64; sys.path.insert(0, "solvers")
import s3c19 as s
pts = [base64.b64decode(l) for l in s.B64_LINES]
cts = [s.ctr_crypt(p, s.fresh_key(1)) for p in pts]
bigrams, words, prefixes = s.build_models()
prev, frag = [32] * len(cts), [""] * len(cts)
COL = 33                       # change this and rerun for a different column
for j in range(COL + 1):
    active, scored = s.column_scores(cts, j, prev, frag, bigrams, words, prefixes)
    best_k = scored[0][1]
    if j == COL:
        print("column %d, %d of 40 lines have a byte here" % (j, len(active)))
        print("lines in the sample: %s" % [i + 1 for i in active])
        for score, k in scored[:4]:
            print("  k=0x%02x  score=%6.2f  gives %r" % (k, score, "".join(chr(cts[i][j] ^ k) for i in active)))
        print("gap between the top two candidates: %.2f" % (scored[0][0] - scored[1][0]))
        print("the solver picked k=0x%02x" % best_k)
    for i in active:
        ch = cts[i][j] ^ best_k
        frag[i] = frag[i] + chr(ch).lower() if s.is_alpha(ch) else ""
        prev[i] = ch
PY
column 33, 3 of 40 lines have a byte here
lines in the sample: [5, 28, 38]
  k=0x97  score= 26.60  gives 'i x'
  k=0x9b  score= 26.00  gives 'e,t'
  k=0x8c  score= 24.73  gives 'r;c'
  k=0x9f  score= 23.19  gives 'a(p'
gap between the top two candidates: 0.60
the solver picked k=0x97
```

The top four candidates sit within 3.5 points of each other, and the top two are
0.60 apart. `k=0x9b` is the true byte: it gives `e` for line 5 and `,` for line 28, the
two bytes the poem actually has. `0x97` wins by 0.60 because `hia` scores as a
plausible letter run against three samples, and 0.60 is noise at this sample size.

### 6. The three misses, measured

```
$ S3C19_SEED=1 python3 - <<'PY'
import sys, base64; sys.path.insert(0, "solvers")
import s3c19 as s
pts = [base64.b64decode(l) for l in s.B64_LINES]
cts = [s.ctr_crypt(p, s.fresh_key(1)) for p in pts]
bigrams, words, prefixes = s.build_models()
rec = s.recover(cts, bigrams, words, prefixes)
miss = [i for i, (p, r) in enumerate(zip(pts, rec)) if p != r]
print("lines not byte-exact:", [i + 1 for i in miss])
for i in miss:
    p, r = pts[i], rec[i]
    pos = [j for j in range(len(p)) if p[j] != r[j]]
    reach = [sum(1 for q in pts if len(q) > j) for j in pos]
    print("line %2d  length %d  differing positions %s  lines reaching each %s"
          % (i + 1, len(p), pos, reach))
    print("   want %r" % p.decode())
    print("   got  %r" % r.decode())
PY
lines not byte-exact: [5, 28, 38]
line  5  length 36  differing positions [33, 35]  lines reaching each [3, 2]
   want 'I have passed with a nod of the head'
   got  'I have passed with a nod of the hia '
line 28  length 34  differing positions [33]  lines reaching each [3]
   want 'He might have won fame in the end,'
   got  'He might have won fame in the end '
line 38  length 38  differing positions [33, 35, 37]  lines reaching each [3, 2, 1]
   want 'He, too, has been changed in his turn,'
   got  'He, too, has been changed in his xu6n '
```

Every miss sits at column 33 or later, where the sample is three lines, two lines,
one line. Line 5 wants `e` and gets `i`; line 28 wants `,` and gets a space (the
trailing space in the quote above is that byte); line 38 needs three columns moved
at once.

### 7. The wrong move: score letters by frequency alone

```
$ S3C19_SEED=1 python3 - <<'PY'
import sys, base64, math; sys.path.insert(0, "solvers")
import s3c19 as s
pts = [base64.b64decode(l) for l in s.B64_LINES]
cts = [s.ctr_crypt(p, s.fresh_key(1)) for p in pts]
count = {}
for w in open("data/words10k.txt"):
    for ch in w.strip().lower() + " ":
        count[ch] = count.get(ch, 0) + 1
total = sum(count.values())
def uni(ch):
    c = chr(ch).lower()
    return math.log((count.get(c, 0) + 1) / total) if 32 <= ch <= 126 else -30.0
ks = bytearray()
for j in range(max(len(c) for c in cts)):
    active = [i for i, c in enumerate(cts) if len(c) > j]
    ks.append(max(range(256), key=lambda k: sum(uni(cts[i][j] ^ k) for i in active)))
rec = [bytes(b ^ ks[j] for j, b in enumerate(c)) for c in cts]
exact = sum(p == r for p, r in zip(pts, rec))
print("unigram only: %d/%d byte-exact, all readable=%s"
      % (exact, len(pts), all(all(32 <= b <= 126 for b in r) for r in rec)))
for i in (0, 4):
    print("%2d | %s" % (i + 1, rec[i].decode()))
PY
unigram only: 0/40 byte-exact, all readable=True
 1 | i have met them at close of day
 5 | i have passed with a nod of the hiUS
```

Frequencies alone give you readable text and nothing exact, because every
sentence-initial capital decodes lowercase. `0/40` is the number, not "a few
lines". Readability is not accuracy and this is the cheapest place to see it.

### 8. The count does not depend on the key

```
$ S3C19_SEED=2 python3 solvers/s3c19.py | tail -1
DETERMINISTIC: 37/40 byte-exact on both fresh keys; every line readable.
```

```
$ S3C19_SEED=3 python3 solvers/s3c19.py | tail -1
DETERMINISTIC: 37/40 byte-exact on both fresh keys; every line readable.
```

Two more keys, same score. The bytes in the miss columns move; the number of
lines the attack gets exactly right does not.

## Why it stops at 37

Greedy per-column scoring is a local method. Each column is decided by 256
candidates scored over whatever lines reach it, and then never revisited. That
works while the sample is fat and fails at the tail:

- The wrong byte and the right byte both produce English in the sample that
  remains (`hia`, `end` plus a space). A word-list bonus cannot prefer truth when
  the lie is a real word.
- Line 38 needs columns 33, 35 and 37 corrected together. Coordinate ascent on a
  per-column score cannot cross a valley that requires three moves to pay off.

The challenge says this about its own exercise: automating it is fine, the
approach is suboptimal. The fix is crib dragging across the XOR of the shortest
ciphertexts, which is Challenge 20 with real ciphertexts. This page does not
pretend substitution scoring converges to the last bytes.

## What this does not prove

- It says nothing about which key was used. It recovers text, not the AES key.
- Forty lines, one nonce, one 16-byte block. A 96-bit nonce or a random nonce per
  message changes the whole picture and neither is tested here.
- The exercise's real target is the poem, and the poem was known to the solver
  because the challenge ships it as plaintext to encrypt. The score against the
  known lines is honest; a run against ciphertext with no known plaintext would
  need the crib pass and is not measured here.

## Exercise

In step 5, change `COL = 33` to `COL = 32` and rerun. Before you look, answer in one
sentence: do you expect the same 0.60-ish gap between the top two candidates, and
why? Column 32 is reached by the same three lines, so if the gap moves a lot, the
number of samples is not the whole story.

## Reader log

**Converted 2026-11-15.** The old file had no `## What to do`, no legend, and one
`## Reproduce this` block whose four expected lines came from a run nobody could
repeat, because the key was random. Two code changes came with the conversion:
`fresh_key(run)` honours `S3C19_SEED`, and the per-column scoring moved into
`column_scores(...)` so step 5 prints candidates from the same code the solver
runs. The unseeded output is unchanged, checked by diffing the full run before and
after the refactor.

If you get stuck, tell me the line you stopped on. That is worth more to me than
a compliment and it is the only thing that tells me where this page fails.
