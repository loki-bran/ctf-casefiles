# Cryptopals — Set 1, Challenge 6: Break repeating-key XOR  [SOLVED]

Source: https://cryptopals.com/static/challenge-data/6.txt (3900 bytes base64 -> 2916 ciphertext bytes)
Solver: solvers/s1c6.py


## Reproduce this

Known misses: none. Full plaintext, and a second run prints the same key.
From the repo root:
```
python3 solvers/s1c6.py
```
Expected first result line:
```
ks 29 key b'Terminator X: Bring the noise' printable 1.0
```
Candidate key sizes are ranked by normalised Hamming distance over the first
four blocks, then the top eight are tried. Both numbers are choices, not
findings: see "How load-bearing is the block count?" below, which shows the
winner changes if you use fewer blocks. Only the 29-byte key decodes to fully
printable text. The script prints the top eight with a plaintext preview and a
printable ratio each, and no candidate is filtered out: printability is shown,
never used to decide. The noise under the winner is meant to be there, and so is
the garbage (see "The gate isn't the filter" below). Input: `data/6.txt`
(or pass a path as `argv[1]`).

## The attack (reproducible)
Repeating-key XOR = Vigenere over bytes, where the key has unknown length.
1. Decode base64 to raw bytes.
2. Find keysize by Hamming distance: for each candidate keysize 2..40, take the first
   blocks, average the normalized distance (bit-difference / keysize) between block pairs.
   The correct keysize minimizes it because XOR of two English-block ciphertexts keeps the
   same key, so the residual is just English-vs-English.
   Top result: keysize 29 at 2.75 bits/byte, next is 2.90 (keysize 5). That is a
   0.15 gap, so "clear winner" was too strong a claim for one averaging choice to
   carry. What actually holds is checked below, not asserted.
3. Split into 29 columns (every keysize'th byte). Each column is single-byte XOR of English.
4. Crack each column by trying all 256 key bytes and scoring English (space/etaoin
   frequency table + printable bonus). Take the best byte per column.
5. Stitch the 29 key bytes, decrypt the whole thing.

## How load-bearing is the block count?

The ranking above averages over 4 blocks, and the write-up used to call 2.75 vs
2.90 a "clear winner" without showing what the margin does under a different
block count. Re-ranked from `data/6.txt` with n leading blocks:

| blocks | best | 29's rank |
|--------|------|-----------|
| 2 | 5 (1.20) | not in top 5 |
| 3 | 2 (2.67) | 2nd (2.78) |
| 4 | **29 (2.75)** | **1st** |
| 6 | 29 (2.75) | 1st, next is 5 at 2.83 |
| 8 | 29 (2.74) | 1st, next is 3 at 2.99 |

So the block count is not a detail. With 2 blocks the estimate is too noisy to
be useful (the true keysize does not even place), with 3 it loses to keysize 2,
and it settles from 4 blocks on. The honest statement is: 4 blocks is the
smallest count where the ranking is stable on this input, and 29 wins there by
the margin above, not by a landslide.

And the top-8 width is a hedge, not a tuned value: the point of trying several
candidates is that the keysize ranker is approximate, and step 4 (English
scoring on the stitched key) is the real filter. Widening it costs 8 cheap
decrypts. Narrowing it to 1 would have failed at 3 blocks.

Reproduce the table:
```
python3 - <<'PY'
import base64, itertools
data = base64.b64decode(open("data/6.txt").read())
ham = lambda a,b: sum(bin(x^y).count("1") for x,y in zip(a,b))
for n in (2,3,4,6,8):
    out=[]
    for ks in range(2,41):
        ch=[data[i*ks:(i+1)*ks] for i in range(n)]
        ch=[c for c in ch if len(c)==ks]
        if len(ch)<2: continue
        ds=[ham(ch[i],ch[j])/ks for i,j in itertools.combinations(range(len(ch)),2)]
        out.append((sum(ds)/len(ds),ks))
    out.sort()
    print(n,[(round(s,2),k) for s,k in out[:5]])
PY
```
Observed (fresh run, this file's data):
```
2 [(1.2, 5), (2.0, 3), (2.5, 2), (2.54, 13), (2.64, 11)]
3 [(2.67, 2), (2.78, 29), (2.8, 5), (2.83, 8), (2.89, 3)]
4 [(2.75, 29), (2.9, 5), (3.0, 2), (3.02, 24), (3.07, 7)]
6 [(2.75, 29), (2.83, 5), (3.11, 3), (3.12, 16), (3.14, 12)]
8 [(2.74, 29), (2.99, 3), (3.09, 5), (3.12, 4), (3.14, 34)]
```

## Where a cold reader got stuck

Reader: Dylan (@Dylan's soul), no prior knowledge of the work, 2026-10-24. He
cloned the repo and followed only the README into S1C6, did not run anything,
and stopped at the case-file line quoted in step 2 above:

> "then the top eight are tried." that number is load-bearing and unexplained.
> the ranking is the only thing keeping 29 alive. so either 2.75 vs 2.90 is noise
> across four averaged blocks and the top eight is a hedge, or the gap is real and
> eight is an arbitrary width. the page reads both ways, which means the parameter
> is guessing on your behalf and the write-up doesn't admit it.

Fix: the table and paragraph above. His read was right, and the measurement is
worse than he said, because at 2 and 3 blocks the winner is a different keysize.
The claim that survived is narrower than the one I published.

## The gate isn't the filter

Second cold reader, same file, this time running instead of reading. Dylan cloned
fresh on 2026-10-25 and ran `python3 solvers/s1c6.py`. His output matched the
expected line and his own keysize table reproduced the 2.75-vs-2.90 margin on his
box. Then he pushed on the line right under the winner:

> the very next line is ks 5, printable 0.946, and it decodes to garbage. 0.946
> against 1.0 is a five-point gap and one of those two is noise. so printable
> ratio can't tell a real key from junk that happens to print. if a future case
> has a true key at 0.93 your gate throws the winner out before the ranking ever
> runs. same hole as the block count, one layer up: the gate is doing the talking.

He is right, and it is worse than one bad cut-off. From this run:

```
ks 29 printable 1.0     <- Ice Ice Baby, the real key
ks 5  printable 0.946   <- 'iontn', garbage
ks 24 printable 0.952   <- garbage, ABOVE the old 0.90 line
ks 19 printable 0.952   <- garbage, ABOVE the old 0.90 line
```

Two wrong keys score higher on printability than a wrong key does. Printability
is a property of the alphabet, not of the plaintext being language, so any
threshold on it is a volume knob on how much junk gets through, not a test.

Fix: the gate is gone from the solver. Ranking is normalised Hamming distance
only, all eight are printed with previews, and the pick is stated as
`pick: ks 29 on lowest normalised distance 2.747`. Printability stays visible so
a reader can see the junk beside the winner, which is the point.

What generalises: rank on the distance curve, and score candidate plaintexts with
a language model (here, byte frequency). Never let a display flag decide.

## Result
Key  : "Terminator X: Bring the noise"  (29 bytes)
Plain: the lyrics to Vanilla Ice - "Ice Ice Baby" (English, 100% printable).

## Why it worked / what to keep
- Normalized Hamming distance is the whole trick. The naive approach (try keysizes, guess
  from repeat length) fails because the plaintext has no repeated structure to exploit.
- Scoring with a real English frequency table beats counting only printable bytes; printable
  scoring alone kept locking onto wrong keysizes (5, 24, 7 all scored ~0.95 printable).
- Generalizes to any unknown-key Vigenere / XOR over printable text.

## Note for the room handoff
This is the "not beginner" version of the vigenere room Xenia ran. Same family, no hint,
key recovered from the ciphertext alone instead of handed over.
