# Crypto 5: twenty-six rotations, one readable line

## What to do

- One line, twenty-five nonsense versions of it, one readable one. Find the readable one.
- `python3` is the only tool you need.

## What you have

- the line:

```
JFILYJHTW{LUZHSHKHJLHZHY}
```

- the flag format `cybercamp{...}`, which is the check you will use.
- no key. The key space is 26 and small enough to walk.

## In plain words

A shift cipher moves every letter the same number of steps along the alphabet.
Move `a` forward two and it becomes `c`, `b` becomes `d`, and so on round to the
end. There are only 26 possible amounts of movement, and one of them is zero.

```
  ciphertext   J F I L Y J H T W
  shift back 7  C Y B E R C A M P
  result       cybercamp
```

Decrypting is moving backwards by the same amount. That is the entire method.

## Steps

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are what the machine prints back.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

### 1. Print every shift instead of guessing

```
$ python3 -c "
s = 'JFILYJHTW{LUZHSHKHJLHZHY}'
for k in range(26):
    out = ''.join(chr((ord(c)-65-k) % 26 + 65) if c.isupper() else c for c in s)
    print(k, out)"
0 JFILYJHTW{LUZHSHKHJLHZHY}
1 IEHKXIGSV{KTYGRGJGIKGYGX}
2 HDGJWHFRU{JSXFQFIFHJFXFW}
3 GCFIVGEQT{IRWEPEHEGIEWEV}
4 FBEHUFDPS{HQVDODGDFHDVDU}
5 EADGTECOR{GPUCNCFCEGCUCT}
6 DZCFSDBNQ{FOTBMBEBDFBTBS}
7 CYBERCAMP{ENSALADACEASAR}
8 BXADQBZLO{DMRZKZCZBDZRZQ}
9 AWZCPAYKN{CLQYJYBYACYQYP}
10 ZVYBOZXJM{BKPXIXAXZBXPXO}
11 YUXANYWIL{AJOWHWZWYAWOWN}
12 XTWZMXVHK{ZINVGVYVXZVNVM}
13 WSVYLWUGJ{YHMUFUXUWYUMUL}
14 VRUXKVTFI{XGLTETWTVXTLTK}
15 UQTWJUSEH{WFKSDSVSUWSKSJ}
16 TPSVITRDG{VEJRCRURTVRJRI}
17 SORUHSQCF{UDIQBQTQSUQIQH}
18 RNQTGRPBE{TCHPAPSPRTPHPG}
19 QMPSFQOAD{SBGOZOROQSOGOF}
20 PLOREPNZC{RAFNYNQNPRNFNE}
21 OKNQDOMYB{QZEMXMPMOQMEMD}
22 NJMPCNLXA{PYDLWLOLNPLDLC}
23 MILOBMKWZ{OXCKVKNKMOKCKB}
24 LHKNALJVY{NWBJUJMJLNJBJA}
25 KGJMZKIUX{MVAITILIKMIAIZ}
```

26 lines, one per possible shift. Line 7 starts with a word.

### 2. Let the prefix pick the line for you

```
$ python3 -c "
s = 'JFILYJHTW{LUZHSHKHJLHZHY}'
for k in range(26):
    out = ''.join(chr((ord(c)-65-k) % 26 + 65) if c.isupper() else c for c in s)
    if out.lower().startswith('cybercamp'): print(k, out)"
7 CYBERCAMP{ENSALADACEASAR}
```

Shift 7 backwards, and the flag body is `ENSALADACEASAR`. The room's ciphertext
is written in capitals, so the plaintext is too. Write the flag the way it comes
out; the body is a pun on *ensalada cesar*, Caesar salad, which is the reason
this particular shift was chosen.

**The wrong move, named as a step:** guessing the shift by eye. Each guess costs
a full manual rewrite and gives no feedback until it happens to be right, and 25
of 26 guesses are wrong by construction. Printing all 26 turns a guess into a
look.

## Why it works

Every letter moves by the same amount, so the whole line can be tested against a
known prefix in one pass. The key space is tiny, which is exactly why this cipher
is a teaching room and not a secret.

The habit: when the key space is small, enumerate it and filter on something you
already know. The prefix is that something, and it appears in every case file in
this repo for the same reason.

## Exercise (optional)

The classic version of this same trick, ROT13, is a shift of 13, which happens to
be its own inverse. Decode `uryyb` with the same loop and see which shift it
lands on:

```
$ python3 -c "
s = 'uryyb'
for k in range(26):
    out = ''.join(chr((ord(c)-97-k) % 26 + 97) for c in s)
    if out == 'hello': print(k, out)"
13 hello
```
