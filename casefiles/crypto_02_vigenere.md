# Case file: crypto/02 Vigenere

Track: joserico00/ctf-challenges -> Cryptography/
Room files: `Cryptography/vigenere/encoded.txt`, `Cryptography/vigenere/info.txt`
Flag format: `cybercamp{...}`

Two files, one hides the key to the other. The order you read them in is the case.

```
encoded.txt: eynttcmbr{raiu}
info.txt:    "Lo que se recupero durante nuestra investigacion fue este llave 'camp'"
```

## Steps

Five of them. Each one is a command and what it should print.

### 1. List the files before opening one

```bash
$ ls
encoded.txt  info.txt
```

Two files. I opened `encoded.txt` and never looked at the other one.

**My wrong move:** treat the ciphertext as the problem and guess the cipher family
from 16 characters. Guessing has no feedback loop: the right cipher with the wrong key
looks exactly like the wrong cipher. I burned the night there.

### 2. Read the file that is not ciphertext

```bash
$ cat info.txt
"Lo que se recupero durante nuestra investigacion fue este llave 'camp'"
```

That is Spanish for: the key recovered during the investigation was `camp`. The key
is written out. It is supposed to be that easy.

Small thing worth noticing: `llave` is a door key or a tap. The word for a cipher key
is `clave`. Whoever wrote the hint used the wrong one, and a clean translation hides
it. Don't clean it.

### 3. Pick the family from the key, not the ciphertext

A *word* as key means the shift repeats. One repeating shift is a Vigenere. Not a
single Caesar.

```text
key:    camp|camp|camp
cipher: eyn t tcmbr{raiu}
```

### 4. Get the rule and the indexing right

```text
P = (C - K) mod 26      subtract, not add
```

Key advances on **letters only**. Braces and punctuation do not eat a key letter, and
that also means the brace does not *reset* the count. The counter just keeps running
across it. Watch the jump from position 9 to position 10 below: index 9 mod 4 = 1, so
after the brace the key starts at `a`, not at `c`.

```text
pos  cipher  key(hop back)  plain
the math, row by row:
 0     e      c  2            c
 1     y      a  0            y
 2     n      m 12            b
 3     t      p 15            e
 4     t      c  2            r
 5     c      a  0            c
 6     m      m 12            a
 7     b      p 15            m
 8     r      c  2            p
 9     {      (no key letter, counter stays at 9)
10     r      a  0            r
11     a      m 12            o
12     i      p 15            t
13     u      c  2            s
```

Read the right column down and you have `cybercamp{rots}` before you run anything.
If your table ends in `p r o t s`, you let the brace reset the key and you are off by
one position for the rest of the word.

### 5. Run it, and check the prefix

```bash
$ python3 solvers/vigenere.py 'eynttcmbr{raiu}' camp
cybercamp{rots}
```

The flag format tells you the first nine letters must be `cybercamp`. Wrong phase or
wrong sign shows up there in one second instead of one night.

## Why it works

Vigenere is a Caesar cipher with a different shift per position: key `a` is shift 0,
`b` is 1, and so on. Because the key is shorter than the text it wraps, so the same
plaintext letter encrypts differently at different positions, which is why raw letter
frequency fails here. With `camp` known, every position's shift is known, and the
cipher becomes five subtractions in a loop.

## Dead ends, kept

1. "Shift cipher, brute all 25 keys." Wrong family, every output was noise.
2. Aligning the key over the braces too. The phase slips and everything after the
   brace is garbage even with the right key.
3. Guessing keys before reading `info.txt`: `campus`, `camping`, `llave`, `clave`,
   `cybercamp`. All wrong. The right key was in the hint file, in Spanish.

## Exercise

### Level 1: key in the hint, same format

```text
encoded.txt: nsoecwnma{gboyfvt}
info.txt:    "La palabra que abrio la puerta era 'luna'"
```

Read the hint first and this is one pass. Go at the ciphertext first and it costs
about what the room cost me. Check with:

```bash
$ python3 solvers/vigenere.py 'nsoecwnma{gboyfvt}' luna
```

Find the key before you run it, or the answer means nothing.

### Level 2: no hint file

```text
encoded.txt: rgwskrihd{gxvz_zxibzfl_uzja_gxvz_ygdei}
```

No `info.txt`, no key, and brute force is not the move. You know one thing the room
didn't tell me: the prefix is `cybercamp{`, so the first nine plaintext letters are
known.

```text
cipher:  r g w s k r i h d
plain:   c y b e r c a m p
shift:   ? ? ? ? ? ? ? ? ?     subtract these nine
```

If the key is shorter than nine, those nine differences repeat, and the repeat is the
length. That is what I should have done instead of guessing `campus`.

Check with `python3 solvers/vigenere.py '<ciphertext>' <key>`. The flag is not the
answer. The key is.