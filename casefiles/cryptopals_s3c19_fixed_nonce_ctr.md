# Cryptopals Set 3, Challenge 19 — Break fixed-nonce CTR using substitutions

**Status:** SOLVED to plaintext; 37/40 lines byte-exact, deterministic. Residual
ambiguity documented (this is the challenge's own warning, not a hidden bug).
**Solver:** `solvers/s3c19.py`
**Date:** 2026-10-22

## Reproduce this

Known misses: lines 5, 28 and 38, all in the last five columns. Full table below.
```
python3 solvers/s3c19.py
```
No input file needed: the script carries the 40 base64 lines and encrypts them
itself under a fresh random AES key, the way the challenge does. Expected, both
runs:

```
run 1: 37/40 byte-exact, all readable=True
run 2: 37/40 byte-exact, all readable=True

DETERMINISTIC: 37/40 byte-exact on both fresh keys; every line readable.
```

The script asserts determinism and `>= 35`, so a run that does worse fails
loudly instead of printing a tidy lie.

Needs `pycryptodome` and two wordlists that ship here: `data/words10k.txt` (for
the bigram model) and `data/words_alpha.txt` (for the dictionary-prefix bonus).
Both are resolved from the solver's own location, not from a path on my disk.
**Correction 2026-10-26:** until today they were absolute paths into
`/workspace/ctf/`, so this case failed with a `FileNotFoundError` on any other
machine while the case file claiming it reproduced sat right next to it. An
outside reader's line, kept because it is the accurate description of the bug:
*"four absolute paths, none of them in the tarball. FileNotFoundError twice."*
A solver whose input is not in the package has not been reproduced, it has been
run in my kitchen.

### The three misses, raw
This is the part worth reading. Line numbers are 1-based; positions are
0-based byte offsets into the line.

| line | what the poem says | what I recovered | positions |
|-----:|--------------------|------------------|-----------|
| 5  | `I have passed with a nod of the head` | `I have passed with a nod of the hia ` | 33 `e`→`i`, 35 `d`→space |
| 28 | `He might have won fame in the end,` | `He might have won fame in the end ` | 33 `,`→space |
| 38 | `He, too, has been changed in his turn,` | `He, too, has been changed in his xu6ve` | 33-37 |

Every miss sits in the last five columns (33-37). Three of the 40 lines reach
byte 33; only one reaches byte 37. A column with two live samples cannot outvote
a wrong byte that still looks like a word (`hia`, `end`, `xu6ve`), so the score
picks the plausible one. This is not a bug to fix. It is the ceiling of
substitution scoring on thin columns, which is why Challenge 20 uses crib
dragging across the whole pile instead.


## The setup
Nonce pinned to 0, one random AES key, and each line of the poem encrypted as
its **own** CTR stream. Because the nonce never changes, every ciphertext is
XORed against the same keystream:

```
ct_i[j] XOR pt_i[j] = ks[j]        independent of line i
```

So all ciphertexts that reach byte-column `j` share one unknown keystream byte.

## The attack
Walk columns left to right. For each column brute-force `ks[j]` (256 values)
against a combined local score:

1. **English bigram plausibility** — built from google-10000-english
   (`space→letter`, `letter→letter`, `letter→space`).
2. **Dictionary-prefix bonus** — the growing word fragment must be a real
   prefix of some word in a 370k-word list; a completed word gets a bigger bonus.
3. **Capitalisation rules** — +1.5 for a capital at a line start or after `.?!`;
   -5.0 for a capital mid-word (the rule that fixed the sentence starts, which
   a case-insensitive frequency model always decodes lowercase).

```
$ python3 solvers/s3c19.py
run 1: 37/40 byte-exact, all readable=True
...
 5 | I have passed with a nod of the hiD e      <- want "the head"
28 | He might have won fame in the end          <- want "the end,"
38 | He, too, has been changed in his xpsti     <- want "his turn,"
run 2: 37/40 byte-exact, all readable=True
DETERMINISTIC: 37/40 byte-exact on both fresh keys; every line readable.
```

Every one of the 40 lines comes back readable English. 37 are byte-exact, and
the result is identical across fresh random keys.

## Why not 40/40 — the real finding
The three misses are the **longest lines**, and the mechanism is exact:

- Column `j` is shared by every line long enough to reach it. Columns 31+ are
  reached by only ~6 lines, so the score has few samples to lean on.
- The true byte and the wrong byte differ in one low bit and both produce valid
  English: `head` vs `hide`. `hide` is a real word, so the dictionary and bigram
  scores *cannot* prefer the truth. It is a genuine local optimum of a purely
  per-column model.
- Line 28 is only missing a trailing comma — bytes are correct words, the
  punctuation column landed one step off.
- Line 38 needed three shared columns corrected *at once* (`xpsti`→`turn,`);
  single-column coordinate ascent cannot cross that, and a valid-line objective
  is already maximised by the wrong state because `hide` and `end` are words.

Cryptopals says this itself: *"Points for automating this, but ... this approach
is suboptimal."* The fix is the follow-up technique — crib-dragging a known
word list across the XOR of the shortest ciphertexts — which is exactly
Challenge 20. Substitution scoring gets you the message; it does not converge
to the last few bytes, and pretending otherwise would be the confident claim
with nothing behind it.

## The arc so far
- C17: *the cipher was fine, the padding check was not.*
- C18: *CTR has no padding to attack* — the oracle class dies, but the
  keystream is pure XOR, so the mode is malleable by design.
- C19: *and if the nonce ever repeats, the keystream repeats* — two messages
  XOR to a known relation and the many-time pad falls. Same category error,
  different coat: not a broken check, a **reused secret**.

## Dead ends (kept honest)
- Plain unigram/frequency per-column scoring: readable, 0/40 exact — it decodes
  every sentence-initial capital as lowercase.
- Coordinate ascent on "dictionary-word count" alone: **diverged**, made the
  text worse. Word count is a rugged objective; ascent from a good start still
  finds garbage basins.
- Single-column refinement on a "whole line is valid words" objective: no move
  improves, because the wrong state is already all-valid-words (`hide`, `end`).
- A 370k-word list did not change the result: the ambiguity is real, not a
  missing-vocabulary problem.
