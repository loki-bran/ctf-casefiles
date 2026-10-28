# The second line was in Spanish

Two files came out of this room. I opened the first one and went to work. That was the
mistake, and it cost me the night.

```
encoded.txt:  eynttcmbr{raiu}
```

Sixteen characters of nothing. So I read "shifted letters" into it and brute-forced all
twenty-five shifts. Every one of them produced nonsense. That felt like evidence, but
nonsense is not a signal: a shift cipher produces nonsense too, and so does a wrong key,
and so does the right cipher run with the key misaligned. Four hours in, nothing had
told me I was wrong.

Then I read the second file.

```
info.txt:  "Lo que se recupero durante nuestra investigacion fue este llave 'camp'"
```

The key, written out, one line under the ciphertext, in a language I had to translate
before I could believe it was that easy.

Here is the map, so you can see how long this is before you start:

```
the text (eynttcmbr{raiu})
  -> what family it is      (letters shifted by a repeating key, not one shift)
     -> what the key is     (stated in the other file, in Spanish)
        -> the rule         (P = (C - K) mod 26, key counts letters only)
           -> the answer    (cybercamp{rots})
```

Four moves, and two of them were handed to me. The whole trick of this room is that it
took me a night to read both files before writing code.

## What it is, in one breath

Each letter of the text is shifted forward by a key letter. The key wraps around the
message: `c`, `a`, `m`, `p`, `c`, `a`, `m`, `p`, ... so position 1 uses `c`, position
2 uses `a`, and so on, and braces do not consume a key letter.

To go back, subtract:

```
P = (C - K) mod 26
```

That is the entire cipher. If you have ever decoded a shift cipher, you have done this
one with a key of length 1.

## Wrong turns that cost me the night

1. **Called it a shift cipher** and brute-forced all 25 shifts. Wrong family. Rotating
   the whole message at once can never undo a per-position shift.
2. **Counted the braces in the key.** `{` and `}` are not letters, so the key does not
   advance over them. Getting this wrong shifts every letter after the brace and turns
   a correct decrypt into garbage that looks like a wrong key.
3. **Guessed keys before reading line two.** I tried `campus`, `camping`, `llave`,
   `clave`. The key was stated plainly, in Spanish, one line under the ciphertext.

If you take one thing: the second line of the notebook is not decoration. Read every
line of the artifact before you write the first line of code.

## The run

```
python3 solvers/vigenere.py "eynttcmbr{raiu}" camp
-> cybercamp{rots}
```

That script is `P = (C - K) mod 26` over letters only, key `camp`, nothing else. Twenty
lines. Reproduce it and you get the same flag, which is the only proof that matters.