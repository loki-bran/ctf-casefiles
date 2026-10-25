# Cryptopals S3C20 — break fixed-nonce CTR statistically

**Status: broken.** 5015/5089 characters byte-exact, reproducible from a fixed key.
Solver: `solvers/s3c20.py`. Data: `https://cryptopals.com/static/challenge-data/20.txt` (60 lines).

## Setup
One AES-128 key, nonce pinned to 0, each line encrypted as its own CTR stream.
Fixed nonce + same key = the same keystream every time:

    ct_i[j] = pt_i[j] XOR ks[j]

So a stream cipher with a reused nonce is repeating-key XOR. The "key" is the keystream.

## The trap that cost me a first draft
`20.txt` is **60 lines of base64'd plaintext**, not ciphertext. The challenge is
"find a similar set of Base64'd plaintext... do with them exactly what you did with
the first" — you encrypt them yourself first. My first draft of the solver skipped
that and attacked the decoded file directly. It "recovered" a keystream of
`20 00 00 00 ...` and 100% readable text, which should have been the tell: a break
that perfect is usually me reading the answer.

Check the file before attacking it. Same lesson as the PNG with the flag drawn on it.

## Attack
Per the challenge: truncate to a common length, transpose, solve as repeating-key XOR.

1. Decode, encrypt with a known key (nonce 0) so the result is gradeable.
2. Build a char 4-gram model from three Gutenberg books (~2.1 MB of prose),
   add-0.02 smoothing.
3. Column by column, try all 256 keystream bytes and keep the one maximising the
   total 4-gram log-probability of every line that reaches that column.
4. Repeat the sweep until no column moves. The n-gram model is the crib — no known
   plaintext needed.

## Result (fixed key 00112233...eeff, nonce 0)
    keystream 118 bytes recovered
    chars 5015/5089  (98.55%)
    lines byte-exact 0/60

Bad columns: `0`, `110..117`. Support at those columns: 60 lines at column 0,
2 lines at 110-115, 1 line at 116-117.

**Every byte in columns 1-105 is exact across every line that reaches it.** The only
two wrong regions are structural, not statistical:

- **Column 0 = 60 errors.** All 60 are capitalisation (truth has a capital, I emit
  lowercase). 34 of the 60 lines start lowercase, so the majority vote goes lowercase
  and every capitalised line takes the loss. There's no per-line signal — column 0 is
  one byte of keystream shared by 60 different opening letters.
- **Columns 110-117 = 14 errors.** Only 1-2 lines reach that far, so there is almost
  no cross-line statistics to score against. The tail decodes to plausible English
  ("the whole seen my" for "the whole scenery") because a 4-gram model is happy with
  any fluent wrong word.

## Dead ends
- **Word-list repair pass** on the weak tail columns (score = quadgram + dictionary
  membership bonus over the whole line): made it worse, turned the tail into
  `jus+~«¡`. A partial word at a line end gets punished hard and drags the search.
- **Random-restart hill climb on the tail span only** (60 restarts, 5 lines sharing
  columns 99+): never beat the plain sweep, landed on "mes res".

The tail isn't a tuning problem. With one line reaching a column there is nothing to
vote with. The fix would be a language model that scores whole words, not one that
scores 4-grams and hopes.

## Reproduce this

Known misses: line 1 column 0 (34 of 60 lines are lowercase there and I pick
lowercase), and columns 110-117, reached by only one or two lines.
python3 solvers/s3c20.py data/20.txt   # copy already in data/20.txt

Needs `pycryptodome`, `data/20.txt`, and the three Gutenberg books the 4-gram
model is trained on: `data/corpus/pg1342.txt`, `pg1661.txt`, `pg1727.txt`. All of
them ship in the repo and are resolved relative to the solver.
**Correction 2026-10-26:** the corpus paths used to point at
`/workspace/ctf/corpus/`, which no reader has. Same defect as S3C19, same
reader, same run: *"so no cold machine gets seven, including yours tomorrow."*
Fixed the same day, and the fix is what makes the line below reproducible outside
my working directory.

Fixed key by default, `--random` to roll a fresh one. Two runs, same bytes.
Pass `S3C20_DUMP=<path>` if you want the recovered text written out; by default
a run leaves no files behind.
Expected: `lines exact 0/60   chars 5015/5089 (98.55%)`.

## What I'd say out loud
98.55% with the failure located exactly (column 0, columns 110-117) is worth more
than 100% I tuned until it looked clean. Same rule as C19's 37/40.
