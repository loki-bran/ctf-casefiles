# Crypto 7: the same numbers, checked from the other end

## What to do

- Twenty-eight numbers. Turn them into the flag.
- `python3` is the only tool you need.

## What you have

- the numbers, in order:

```
99 121 98 101 114 99 97 109 112 123 100 101 99 105 109 97 108 115 97 115 108 101 116 116 101 114 115 125
```

- the flag format `cybercamp{...}`.
- no key, and this time not even a new trick: Crypto 6 was the same mechanic.
  The value of this file is the check that tells you which of the two number
  schemes you are holding, without a guess.

## In plain words

Two common ways to write a sentence as numbers:

```
letter positions   a=1, b=2, ... z=26        every number is 1 to 26
character table    a=97, b=98, ... {=123      numbers run past 26
```

Both look like a row of numbers with spaces. The range of the row says which one
you have, and that costs one command.

```
  1 ... 26        letter positions
  65 ... 122      characters (plus 123 and 125 for the braces)
```

## Steps

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are what the machine prints back.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

### 1. Ask the row what range it lives in

```
$ python3 -c "
ns = '99 121 98 101 114 99 97 109 112 123 100 101 99 105 109 97 108 115 97 115 108 101 116 116 101 114 115 125'.split()
print(len(ns), min(map(int, ns)), max(map(int, ns)))"
28 97 125
```

The smallest number is 97 and the largest is 125, so this is not a letter-position
row: nothing here could be `a` = 1. It is the character table.

### 2. Convert

```
$ python3 -c "print(''.join(chr(int(n)) for n in '99 121 98 101 114 99 97 109 112 123 100 101 99 105 109 97 108 115 97 115 108 101 116 116 101 114 115 125'.split()))"
cybercamp{decimalsasletters}
```

That is the flag, braces included.

**The wrong move, named as a step:** assuming two rooms with similar names share
a mechanic. `ascii` and `decimal` both encode characters here, but a row of small
numbers in the next room could be letter positions instead, and reading it with
`chr()` produces control characters instead of a flag. The range check above is
the one-line way to never make that assumption.

## Why it works

One number, one character, same as Crypto 6. The interesting part is not the
conversion, it is having a check that runs before the conversion.

The habit: when you meet a row of numbers, note the range first. It is the
cheapest fact available and it eliminates half the possible schemes.

## Exercise (optional)

Write `hi` both ways and compare the rows:

```
$ python3 -c "print(' '.join(str(ord(c)) for c in 'hi'))"
104 105
$ python3 -c "print(' '.join(str(ord(c)-96) for c in 'hi'))"
8 9
```

The first row is 104 and 105, the second is 8 and 9. Same word, two alphabets,
and the ranges are the tell.
