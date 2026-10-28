# Case file: crypto/02 Vigenere

Track: joserico00/ctf-challenges -> Cryptography/
Room files: `Cryptography/vigenere/encoded.txt`, `Cryptography/vigenere/info.txt`
Flag format: `cybercamp{...}`

```
encoded.txt: eynttcmbr{raiu}
info.txt:    "Lo que se recupero durante nuestra investigacion fue este llave 'camp'"
```

Two files. One of them is the answer to the other. The order you read them in is the
whole case.

## Reproduce this

From the repo root:

```bash
python3 solvers/vigenere.py 'eynttcmbr{raiu}' camp
```

Expected line: `cybercamp{rots}`

## Steps

Follow these in order. Skipping one is what cost me the night.

### Step 1. Count the files before you open one.
There are two. I opened `encoded.txt` and never looked at the other one.

**Wrong move, mine:** treat the ciphertext as the problem and start guessing the
family from sixteen characters. With one short string and no hint you are testing
guesses against nothing. Nonsense does not tell you that you guessed wrong, because
the right cipher with the wrong key also produces nonsense. I burned the night there.

### Step 2. Read the file that is not ciphertext.
`info.txt` says: the key recovered was `camp`. It is written out, plainly, in Spanish.
Translate the sentence before deciding it can't be that easy.

### Step 3. Decide the family from the key, not from the ciphertext.
The hint gives a *word* as a key, and a word that repeats. That rules out a single
shift cipher. It is a repeating-key shift (Vigenere): each letter of the text is
shifted by the next letter of the key, and the key wraps.

### Step 4. Get the rule and the indexing right.
`P = (C - K) mod 26`, subtract, not add (add and you get a Caesar of the key).
The key advances on **letters only**; braces and punctuation do not consume a key
letter. That detail is the second thing that turns an almost-right run into garbage.

### Step 5. Run it and check the prefix.
The flag format tells you the first nine plaintext letters must be `cybercamp`.
If your run doesn't start with that, the phase or the sign is wrong, and you know it
in one second instead of one night.

## Why it works

Vigenere is a Caesar cipher with a different shift per position. Key letter `a` means
shift 0, `b` means 1, and so on. Encrypting moves each letter forward by its key
letter; decrypting moves it back. Because the key is a word and the text is longer
than the word, the key repeats, so the same plaintext letter at two positions lands
on two different ciphertext letters. That is why frequency counting on the raw text
fails here, and why a key of known length changes everything: with `camp` known, every
position's shift is known.

Checked against the prefix, letter by letter: `e`-`c` = 2 = `c`, `y`-`a` = 24 = `y`,
`n`-`m` = 1 = `b`, `t`-`p` = 4 = `e`. The run keeps that alignment through the brace
and returns `cybercamp{rots}`.

## Dead ends, kept

1. "Shift cipher, brute all 25 keys." Wrong family. Every output was noise.
2. Aligning the key over the braces too. The phase slips and everything after the
   brace is garbage even with the right key.
3. Guessing keys before reading `info.txt`: `campus`, `camping`, `llave`, `clave`,
   `cybercamp`. All wrong. The right key was stated in the hint file, in Spanish.

## Exercise

### Level 1: same format, new text

One Spanish sentence hides the key again, and the answer I want is the key, not the
plaintext.

```
encoded.txt: nsoecwnma{gboyfvt}
info.txt:    "La palabra que abrio la puerta era 'luna'"
```

If you read the hint file before you started guessing, you'll get there in one pass.
If you skipped Step 1 and went at the ciphertext, this exercise will cost you
roughly what the room cost me. (`python3 solvers/vigenere.py 'nsoecwnma{gboyfvt}' luna`
will tell you whether you were right, but find the key before you run it.)

### Level 2: no hint file at all

Only the ciphertext this time. No `info.txt`, no Spanish sentence, no key.

```
encoded.txt: rgwskrihd{gxvz_zxibzfl_uzja_gxvz_ygdei}
```

You are not meant to brute it. You already know something the room did not tell me:
the flag prefix is `cybercamp{`, so the first nine plaintext letters are known. Line
those nine against the first nine ciphertext letters, subtract, and the key falls out.
If the key is shorter than nine, the first nine differences repeat, and the repeat is
the length.

That is the move I should have made on the room instead of guessing `campus`. Known
plaintext beats a dictionary every time.

Check it with `python3 solvers/vigenere.py '<ciphertext>' <key>` and compare the flag
against what you claimed the key was. The flag is not the answer. The key is.
