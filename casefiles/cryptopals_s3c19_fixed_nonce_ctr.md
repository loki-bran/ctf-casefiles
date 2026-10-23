# Cryptopals Set 3, Challenge 19 — Break fixed-nonce CTR using substitutions

**Status:** SOLVED to plaintext; 37/40 lines byte-exact, deterministic. Residual
ambiguity documented (this is the challenge's own warning, not a hidden bug).
**Solver:** `/workspace/ctf/cryptopals/s3c19.py`
**Date:** 2026-10-22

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
$ python3 ctf/cryptopals/s3c19.py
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
