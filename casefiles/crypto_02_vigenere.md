# Crypto 2: a scrambled flag, and a hint that hands you the key

## What to do

Two text files from a practice room. One is a scrambled flag, the other is a hint that gives you the word to unscramble it.

- Work it by hand first, then confirm with one command.
- The command needs `python3`; everything before it needs nothing but counting and small subtraction.

## What you have

- `encoded.txt`: the scrambled flag, 15 characters (13 letters and two braces).
- `info.txt`: one Spanish sentence with the key inside it.
- the flag format `cybercamp{...}`, which is the check you will use.
- both files also ship in this repo at `data/vigenere_room/`, so the two commands
  below are typed from the repo root and print what the room printed.

## In plain words

Moving a letter along the alphabet by a fixed number of steps is a shift. Scrambling
with a fixed shift is one Caesar cipher, and there are only 26 of those. Scramble
with a **word** instead, one step count per letter taken from the word, and the same
plaintext letter comes out different at different positions. That is the whole trick,
and it is why guessing single shifts fails here.

Decrypting walks backwards by the same step counts, in order, over and over:

```
cipher   e y n t t c m b r { r a i u
key      c a m p c a m p c   a m p c
plain    c y b e r c a m p   r o t s
                         ^ the brace eats no key letter and resets nothing
```

Both numbers you need are in the files. The order you read them in is the case.

## Steps

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are what the machine prints back.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

No terminal? Both file contents are printed in full below, the arithmetic in
step 4 is done with your eyes, and step 5 only confirms what step 4 already gave you.
Nothing here is solvable only by running code.

### 1. Count the files before opening one

```
$ ls -1 data/vigenere_room
encoded.txt
info.txt
```

Two files. (`-1` asks for one name per line, which is also what you get when the
output is piped somewhere, so the block above is the same either way.) My wrong move
was to open `encoded.txt` and never look at the other one.

### 2. Read the file that is not ciphertext

```
$ cat data/vigenere_room/info.txt
"Lo que se recupero durante nuestra investigacion fue este llave 'camp'"
```

That is Spanish for: the key recovered during the investigation was `camp`. The key
is written out. It is supposed to be that easy.

Small thing worth noticing: `llave` is a door key or a tap. The word for a cipher key
is `clave`. Whoever wrote the hint used the wrong one, and a clean translation hides
it. Don't clean it.

### 3. Pick the family from the key, not the ciphertext

A word as the key means the shift repeats, so this is a Vigenere, not a single Caesar.
Every cipher letter has exactly one key letter over it:

```
cipher: e y n t | t c m b | r { | r a i u
key:    c a m p | c a m p | c   | a m p c
```

The pipes group the key as `camp`, repeated. The third group is the trap: the brace
`{` sits in it and has nothing above it. Braces and punctuation take no key letter,
but they also don't reset the count, so the key carries on straight through. 13 key
letters for 15 cipher characters, and the opening brace is the whole thing.

**The wrong move, named as a step:** reading the key as aligned with the punctuation
too. Then position 9 takes a key letter it should not, everything after the brace
shifts by one, and even the right key gives garbage.

### 4. Get the rule and the indexing right

Start with it as letters, no arithmetic:

```
cipher letter - key letter = plain letter
```

Encrypting walks forward through the alphabet by the key, decrypting walks backward
by the same amount. Written out:

```
P = (C - K) mod 26
```

`C` is the letter you were handed, `K` is the key letter above it, `P` is the one you
want. Line the alphabet up with numbers, starting at zero:

```
letter:  a  b  c  d  e  f  g  ...  w  x  y  z
number:  0  1  2  3  4  5  6  ... 22 23 24 25
```

First letter of the cipher, `e`, with the key `c` above it:

```
cipher e  ->  find e on the row  ->  4
key    c  ->  find c on the row  ->  2
4 - 2 = 2
2 on the row is c            so e comes from plaintext c
```

Next one, same way, no shortcuts:

```
cipher y  ->  24
key    a  ->   0
24 - 0 = 24
24 is y                      so y comes from plaintext y
```

And the one that wraps, key `m` over cipher `n`:

```
cipher n  ->  13
key    m  ->  12
13 - 12 = 1                  so n comes from plaintext b
```

That is all `mod 26` does. If the subtraction goes below zero, count back up from the
top: `a` back one is `z`, `a` back two is `y`.

```
cipher a  ->  0
key    d  ->  3
0 - 3 = -3                   too low, so add 26: 23
23 is y                      so a comes from plaintext y
```

Row by row with the index written out. Watch position 9 to 10: the brace eats no key
letter and resets nothing, so index 9 mod 4 = 1 and the key picks up at `a`, not `c`.

```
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

Read the right column down: `cybercamp{rots}` before you run anything. If your table
ends in `p r o t s`, you let the brace reset the key.

### 5. Run it, and check the prefix

```
$ python3 solvers/vigenere.py 'eynttcmbr{raiu}' camp
cybercamp{rots}
```

The flag format says the first nine letters must be `cybercamp`. Wrong phase or wrong
sign shows up there in one second instead of one night.

## Why it works

Vigenere is a Caesar cipher with a different shift per position: key `a` is shift 0,
`b` is 1, and so on. Because the key is shorter than the text it wraps, so the same
plaintext letter encrypts differently at different positions, which is why raw letter
frequency fails here. With `camp` known, every position's shift is known, and the
cipher becomes thirteen subtractions in a loop.

The habit worth keeping: read the file that is not ciphertext first. With 15
characters there is no feedback loop, and the right cipher with the wrong key looks
exactly like the wrong cipher.

## Dead ends, kept

1. "Shift cipher, brute all 25 keys." Wrong family, every output was noise.
2. Aligning the key over the braces too. The phase slips and everything after the
   brace is garbage even with the right key.
3. Guessing keys before reading `info.txt`: `campus`, `camping`, `llave`, `clave`,
   `cybercamp`. All wrong. The right key was in the hint file, in Spanish.

## Exercise (optional)

Not part of the room. Do it only if you want to test the method on something the hint
doesn't hand you.

```
encoded.txt: rgwskrihd{gxvz_zxibzfl_uzja_gxvz_ygdei}
```

No `info.txt`, no key, and brute force is not the move. You know one thing the room
didn't tell me: the prefix is `cybercamp{`, so the first nine plaintext letters are
known.

```
cipher:  r g w s k r i h d
plain:   c y b e r c a m p
shift:   ? ? ? ? ? ? ? ? ?     subtract these nine
```

If the key is shorter than nine, those nine differences repeat, and the repeat is the
length. That is what I should have done instead of guessing `campus`.

Check with `python3 solvers/vigenere.py '<ciphertext>' <key>`. The flag is not the
answer. The key is.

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
puzzle, which is not the same as opening with the point of the file.

What the file does now, and why it differs from her ask: the README says what the repo
is for, and this file opens with its own job in one line, because a reader who is handed
a single file looks for the instructions first. Both readings came from real readers of
this same file, and they pull in opposite directions. The later ruling wins: job first,
and the repo's reason stated once at the top of the README.

Limit of this run: she named a place, not a line, so this is a start-stall and not a
mid-file stuck line. Counted as the third case with an outside reader, with that
difference stated. Second sentence above is a relay through a third person, not a
transcript I hold.