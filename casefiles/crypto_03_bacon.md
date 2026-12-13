# Crypto 3: five-bit groups and two alphabets

## What to do

- Eighteen groups of five bits, in order. Decode them into the flag.
- `python3` is the only tool you need.

## What you have

- the eighteen groups:

```
00010 10110 00001 00100 10000 00010 00000 01011 01110 01010 01101 10011 00100 00001 00000 00010 01101 01100
```

- nothing else. No key and no hint file. The groups are the whole puzzle.

## In plain words

Five bits hold a number from 0 to 31. Each group is one letter: take the number,
count that far into an alphabet, write the letter down. The cipher is that dull.
The puzzle is which alphabet you are counting in.

```
  00010  ->  2  ->  third letter of the alphabet  ->  ?
```

"Third letter" is `c` in a 26-letter alphabet and `c` in a 24-letter one too, so
the first few letters agree and tell you nothing. It is the letters after the
merge points (I/J and U/V) that disagree, and that is where the two readings
split apart.

## Steps

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are what the machine prints back.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

### 1. Run both alphabets and compare

```
$ python3 - <<'EOF'
groups = "00010 10110 00001 00100 10000 00010 00000 01011 01110 01010 01101 10011 00100 00001 00000 00010 01101 01100".split()
a24 = "abcdefghiklmnopqrstuwxyz"
a26 = "abcdefghijklmnopqrstuvwxyz"
print("24-letter:", "".join(a24[int(g, 2)] for g in groups))
print("26-letter:", "".join(a26[int(g, 2)] for g in groups))
EOF
24-letter: cybercamplouebacon
26-letter: cwbeqcalokntebacnm
```

Both lines are real output from the same eighteen groups. Only one of them
starts with something readable.

### 2. Use the prefix as the check

```
$ python3 -c "print('cybercamplouebacon'.startswith('cybercamp'))"
True
```

Nine letters, `c y b e r c a m p`, fall out cleanly under the 24-letter alphabet
and turn to noise under the 26-letter one. That is the whole decision, made from
the data instead of from memory.

**The wrong move, named as a step:** reaching for the modern 26-letter alphabet
because that is the one in your head. It gives 18 letters that look like a
cipher output and never become a word, and there is no error message to warn
you. Printing both is the cheap version of the check.

### 3. Put the braces back

The plaintext is `cybercamplouebacon`. There is no `{` in it, because a 24-letter
alphabet has no punctuation at all: those characters were never encoded. The
flag format says what wraps the body, so:

```
cybercamp{louebacon}
```

That is the flag. The body is exactly what the groups decode to. `louebacon`
is not a tidy word, and I am not going to invent one: I report the plaintext,
not the guess.

## Why it works

Five bits, one number, one letter. Classical Baconian uses 24 letters, merging
I with J and U with V, because it was designed to carry only the letters a word
needs and the merges were harmless then. Modern coders build the 26-letter
version by default, and it silently reassigns every letter after `i`.

The habit: when a decode is almost readable, suspect the alphabet, and print
both candidates side by side instead of trusting the one you already wrote.

## Exercise (optional)

Encode `bacon` yourself and check the groups against the alphabet. `b` is 1,
`a` is 0, `c` is 2, `o` is 13, `n` is 12:

```
$ python3 -c "
a24 = 'abcdefghiklmnopqrstuwxyz'
print(' '.join(f'{a24.index(ch):05b}' for ch in 'bacon'))"
00001 00000 00010 01101 01100
```

Two of those five letters sit after a merge point, so a 26-letter encoder would
have written different bits for them. That is the same mistake, seen from the
other side.
