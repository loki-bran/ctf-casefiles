# Cryptopals Set 1, Challenge 6: 2,876 bytes of ciphertext and no key handed over

File to be decrypted: `data/6.txt`, 3,900 bytes of base64 that decode to 2,876 bytes of ciphertext.
The same bytes are published at https://cryptopals.com/static/challenge-data/6.txt, if you want to compare.

Solver: `solvers/s1c6.py`, in this repo. To get it and the file together:

`git clone https://gitea.com/loki-s3c/ctf-casefiles`

How you run it is step 3, with its output under it.

Disclaimer: the key and the plaintext below were produced by a second run that
prints the same bytes. I have not watched you run yours. If it disagrees with mine,
yours is the one I want to hear about.

## What to do

Recover the plaintext and the key behind `data/6.txt`. Nothing is given: no key, no
key length, no hint. You need `python3` and nothing else, and every step below is a
command typed from the repo root.

## What you have

- `data/6.txt`: the file to be decrypted. 3,900 bytes of base64 that decode to 2,876 bytes of ciphertext.
- `solvers/s1c6.py`: my solver, 54 lines, so you can read every choice it makes.
- the English letter-frequency table inside it: the one place a judgement call lives.

## In plain words

Base64 is packing, not encryption. Decode it and you get raw bytes.

Those bytes were made by taking English text and XORing each byte with a key that
repeats. The key is unknown length and unknown content, so there are two unknowns
stacked on each other. Pulling them apart is the whole case:

```
data/6.txt  --base64-->  2,876 bytes  --XOR-->  English
                          ^ key repeats, length unknown
                          ^ key bytes unknown
```

The way in: two ciphertext blocks of the same length, XORed together, cancel the key
and leave English-vs-English. English-vs-English has fewer bit differences than
random-vs-random, so the length that minimises the difference is the key length. Then
each column of bytes is a single-byte XOR, which you can try all 256 ways of.

The method is four moves: decode, find the key length, crack each column as a
single-byte XOR, stitch the key. Steps 1 to 3 do that. Step 4 does the boring thing
and checks that the key length the method picked is not an accident of how many
blocks I averaged over.

## Steps

`$` starts a command you type. Unmarked lines under it are the machine's output. A
`c`-tagged box is the target's source quoted. The picture is a drawing.

### 1. Size the file before decoding it

```
$ wc -c data/6.txt
3900 data/6.txt
```

3,900 characters, not 3,900 bytes of ciphertext. Base64 carries 3 bytes in 4
characters and the newlines are packing. Count again after decoding, in step 2.

```
disk   3,900 chars  |  one of them every 60 is a line break
```

The wrong move is to treat 3,900 as the size of the thing you are attacking. It is
the size of the envelope.

### 2. Decode it

```
$ python3 - <<'PY'
import base64
d = base64.b64decode(open("data/6.txt").read())
print(len(d), "bytes decoded")
PY
2876 bytes decoded
```

```
base64   4 chars  ->  3 raw bytes          (64^4 = 2^24 = 3 x 2^8)
newlines dropped
                    ----------
                    2,876 raw bytes  =  the ciphertext
```

2,876 is the number that matters, and it is this file's number. My older header said
2,916 ciphertext bytes, which was wrong; the command above is the one to trust.

### 3. Rank the key lengths, then crack the key

```
$ python3 solvers/s1c6.py
top keysizes: [(2.75, 29), (2.9, 5), (3.0, 2), (3.02, 24), (3.07, 7), (3.08, 6)]
ks 29 key b'Terminator X: Bring the noise' printable 1.0
   preview: I'm back and I'm ringin' the bell \nA rockin' on the mike while the fly girls yell \nIn ecstasy in the
ks 5 key b'iontn' printable 0.946
   preview: t-q9efmq;}'St\x1d\x0bv&rz znes rnx1Xiqo=\nI;si-Z< \x11<oo) rd*#sje<|Hbwg'ngx z8Os(Etkt(7ej`o\nRi:oYbheuy5sh=:D1
ks 2 key b'in' printable 0.945
   preview: t,v#bakq&}'Rs\x07\x0cq rg zobi'uhx,Xiph'\rN=st-Z='\x0b;hi)=rd+$imb:|Ubwf t`\x7f&z%Os)Bnls.7xj`n\rHn=iY\x7fhet~/to;:Y1
ks 24 key b'nitioonornotioinioinoont' printable 0.952
   preview: s+k$d`lp=}!Hs\x06\x0cq sg |nes ru\x7f*Ynqs'\x0bT=rt-Z<'\x0b=in3:uy,"hjc!|Sxwg t`~&z#Nt3Eiqt(6\x7fk{n\x0bRn<iY\x7fietx.su<=D6
ks 7 key b'nonriii' printable 0.95
   preview: s-q?bfkq }<Us\x00\x0bp'ng'zodi<rh\x7f+Ynlh \rN;so*Z: \n<ti.=rb+?nme=}R~wa tf\x7f=}%Ht(Erlt.7~j{i\rOi<nE\x7foetx/oh;=^0
ks 6 key b'ininot' printable 0.948
   preview: t,v#d{kq&}!Hs\x07\x0cq&hg zods'uhx*Biph'\x0bT=st-\''\x0b;ho3=rd+"smb:|Sxwf tfe&z%Ou3Bnls(-xj`n\x0bRn=iYyret~/ru;:Y1
ks 19 key b'nieinotiisnontoniii' printable 0.952
   preview: s+z$e`vv&` St\x1d\nq ug zdbi!oh\x7f6Xopu&\nI=ts*V: \n&oi4:sc1"ime:|Uiwf&n`x<z#On(Eilt)0tmgo\x10On nXxrct~(to;1Y1
ks 20 key b'ioitno n iinoonniiin' printable 0.946
   preview: t-v9e`"qoz'Ru\x06\x0bq ug znbs t!xe_ipn&\nN=tt-Z<'\x11<i )tud+"hjb:{Ubwg ng~ozlHs)Doks.0xj`o\rRi< Y6oetx.so;=Y1
pick: ks 29 on lowest normalised distance 2.747
```

```
key length  ->  29 columns, each column is single-byte XOR of English

  col 0   col 1   col 2        ...        col 28
   |        |       |                        |
   v        v       v                        v
 256 tries per column -> one best byte -> 29 bytes = the key
```

The first line is the ranking: keysize 29 at 2.747 bits per byte, then 5 at 2.9.
The `ks 29 key b'...' printable 1.0` line is the recovered key. The `pick:` line at
the end states why that one wins: lowest normalised distance.

`printable` is shown, never used to decide. Look at the candidates under the winner
and you can see why: keysize 24 and 19 both score 0.952 and decode to junk, which is
higher than some wrong keys. Printability measures the alphabet, not the language.

### 4. Check whether four blocks is a real choice or a lucky one

```
$ python3 - <<'PY'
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
2 [(1.2, 5), (2.0, 3), (2.5, 2), (2.54, 13), (2.64, 11)]
3 [(2.67, 2), (2.78, 29), (2.8, 5), (2.83, 8), (2.89, 3)]
4 [(2.75, 29), (2.9, 5), (3.0, 2), (3.02, 24), (3.07, 7)]
6 [(2.75, 29), (2.83, 5), (3.11, 3), (3.12, 16), (3.14, 12)]
8 [(2.74, 29), (2.99, 3), (3.09, 5), (3.12, 4), (3.14, 34)]
```

```
blocks n:   2        3        4        6        8
winner:     5        2       29       29       29
29's rank:  out    2nd      1st      1st      1st
                       ^ the ranking only settles from here on
```

Read down the second column. With 2 blocks the true length does not even place, with
3 it loses to keysize 2, and it wins from 4 on. So 4 is the smallest count where the
ranking is stable on this input, not a default I inherited. The longer write-up of
that is below, under "How load-bearing is the block count?".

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
and stopped at a line that the older version of this file printed under its
reproduce section (now replaced by step 4 above):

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
