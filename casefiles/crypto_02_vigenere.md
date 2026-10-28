# Case file: crypto/02 Vigenere

## What this is, and why

This repo is a pile of breaks I actually did, written down so somebody who is not me can
check them: each case file has the puzzle, the commands, the numbers, and the flag, in
the order it happened. Reading one should let you reproduce the break on your own machine
without asking me anything.

This file is one of those breaks: a Vigenere cipher from an online practice room. Its
job is to take you from two text files you have never seen to the flag, by hand first,
and then show the same break as a command you can run.

In one view, the whole case is four lines:

```
info.txt     "Lo que se recupero ... fue esta llave 'camp'"
             -> the Spanish line names the key: camp

encoded.txt  eynttcmbr{raiu}
             -> that is the scrambled flag, 14 letters

both         shift each cipher letter back by its key letter
             -> readable text, and the flag is buried in it
```

Everything below the next heading is the case itself.

## The case

Two text files from a practice room. One is a scrambled flag, the other is a hint that
hands you the word to unscramble it. You do it by hand first, then with one command.

**What you are solving for:** the flag, a line that looks like `cybercamp{something}`.
That is the whole goal. Nothing else in this file is a goal.

**What you need before you start:** nothing but counting and small subtraction. No
cipher has to be known in advance, because every word is glossed below before it is
used.

**Where the codes go.** Every block that starts with `$` is a line you type in a
terminal, at the prompt, and the line under it is what the computer prints back. If you
do not use a terminal, you can skip all of them and still finish this case: the contents
of both files are printed right below, the arithmetic in step 4 is done with your
eyes, and the one command in step 5 is only there to confirm what step 4 already gave
you. Nothing in this file is solvable *only* by running code.

**The words used here**

| word | plain meaning |
|---|---|
| plaintext | the readable message, the one you want |
| ciphertext | that message after it is scrambled |
| key | a short word that decides how each letter is scrambled. The hint file hands it to you |
| shift | how far a letter moves along the alphabet: `a` is 0, `b` is 1, ... `z` is 25 |
| Caesar | every letter moves the same number of steps |
| Vigenere | the number of steps changes per letter, following the key |
| mod 26 | counting wraps at 26, so one step past `z` is `a` |

Track: joserico00/ctf-challenges -> Cryptography/
Room files: `Cryptography/vigenere/encoded.txt`, `Cryptography/vigenere/info.txt`
Flag format: `cybercamp{...}`

One file hides the key to the other. The order you read them in is the case.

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

No terminal? Then this step is already done for you: the two files are named and printed
in the box above. Read the step as "notice there are two files" and go on.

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

No terminal? The line quoted under the `$ cat` command is the whole file. That is what
you would have seen.

Small thing worth noticing: `llave` is a door key or a tap. The word for a cipher key
is `clave`. Whoever wrote the hint used the wrong one, and a clean translation hides
it. Don't clean it.

### 3. Pick the family from the key, not the ciphertext

A **word** as key means the shift repeats. One repeating shift is a Vigenere. Not a
single Caesar.

Every pipe sits over a pipe, so each cipher letter has exactly one key letter above it:

```text
cipher: e y n t | t c m b | r { | r a i u
key:    c a m p | c a m p | c   | a m p c
```

The pipes group the key as `camp`, repeated. Notice the third group: the brace `{`
sits in it and has nothing above it. Braces and punctuation take no key letter, but
they also don't reset the count, so the key carries on straight through. 13 key
letters for 14 cipher characters, and that one missing letter is the whole trap.

### 4. Get the rule and the indexing right

Start with it as letters, no arithmetic:

```text
cipher letter - key letter = plain letter
```

Encrypting walks forward through the alphabet by the key. Decrypting walks backward
by the same amount. Same formula, written out:

```text
P = (C - K) mod 26
```

Read it as: `C` is the letter you were handed, `K` is the key letter above it, `P` is
the one you want.

Now do it with your fingers. Line the alphabet up with numbers, starting at zero:

```text
letter:  a  b  c  d  e  f  g  ...  w  x  y  z
number:  0  1  2  3  4  5  6  ... 22 23 24 25
```

Take the first letter of the cipher, `e`, and the key above it, `c`:

```text
cipher e  ->  find e on the row  ->  4
key    c  ->  find c on the row  ->  2
4 - 2 = 2
2 on the row is c            so e comes from plaintext c
```

Do the next one the same way, no shortcuts:

```text
cipher y  ->  24
key    a  ->   0
24 - 0 = 24
24 is y                      so y comes from plaintext y
```

And the one that needs the wrap, key `m` over cipher `n`:

```text
cipher n  ->  13
key    m  ->  12
13 - 12 = 1                  so n comes from plaintext b
```

That is all `mod 26` does. If the subtraction goes below zero, count back up from the
top: `a` back one is `z`, `a` back two is `y`.

```text
cipher a  ->  0
key    d  ->  3
0 - 3 = -3                   too low, so add 26: 23
23 is y                      so a comes from plaintext y
```

Row by row with the index written out. Watch position 9 to 10: the brace eats no key
letter and resets nothing, so index 9 mod 4 = 1 and the key picks up at `a`, not `c`.

```text
pos  cipher  key  back  plain
  0    e      c      2  c
  1    y      a      0  y
  2    n      m     12  b
  3    t      p     15  e
  4    t      c      2  r
  5    c      a      0  c
  6    m      m     12  a
  7    b      p     15  m
  8    r      c      2  p
  9    {                (no key letter, counter stays at 9)
 10    r      a      0  r
 11    a      m     12  o
 12    i      p     15  t
 13    u      c      2  s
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

## Exercise (optional)

Not part of the room. Do it only if you want to test the method on something the hint
doesn't hand you.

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

The warm-up exercise that used to sit here (key in the hint, different word) was the
room over again. One real exercise is enough.

## Reader test, cold

Read by someone who has not written code in about ten years, unnamed, and not told
whose file it was. What she said, verbatim:

> "it's not beginner friendly because of the technical terms. And she completely does
> not understand what it's for."

Her stop is the top of the file, not a line inside it: this version opened with file
names, a track and a flag format, and never said what you were solving or what the
words meant. Someone out of practice cannot autofill that from habit, which is why she
was the right reader and why the fix is here rather than in step 4.

The fix, as shipped: the opening above now says what the flag is, that no prior
knowledge is needed, and glosses every technical word in one plain sentence each,
before any of them is used. The step order is unchanged.

Second round, after the fix above shipped, relayed to me by the person who handed her the
file. Her words:

> "she thinks you need to start with what is the repo for. Since you started with the
> instructions, she got confused because humans don't like following blindly. But the
> steps were easy to follow for her."

That is the difference between a fix and a real fix. The first version opened with the
puzzle, which is not the same as opening with the point of the file. Shipped fix: a
`## What this is, and why` section above everything, saying what the repo is for and what
this one file is for, and only then `## The case`.

Limit of this run: she named a place, not a line, so this is a start-stall and not a
mid-file stuck line. Counted as the third case with an outside reader, with that
difference stated. Second sentence above is a relay through a third person, not a
transcript I hold.
