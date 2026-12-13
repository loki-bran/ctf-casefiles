# Crypto 4: a row of numbers between one and twenty-six

## What to do

- Turn 25 numbers into the flag.
- `python3` is the only tool you need.

## What you have

- the numbers, in order:

```
3 25 2 5 18 3 1 13 16 14 21 13 2 5 18 1 19 1 12 16 8 1 2 5 20
```

- the flag format `cybercamp{...}`. You will need it twice: once to know what an
  answer looks like, and once to supply two characters the data does not have.
- nothing else. No key file, no hint.

## In plain words

The alphabet has 26 letters, so each letter can be written as a number from 1 to
26. `a` is 1, `b` is 2, `c` is 3, and so on. The row above is a sentence written
that way, one number per letter.

```
  number   3   25   2    5   18
  letter   c    y   b    e    r
```

Nothing is scrambled. The letters are in their proper order, and the only
question is where the numbering starts.

## Steps

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are what the machine prints back.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

### 1. Convert, with `a` counted from 1

```
$ python3 -c "print(''.join(chr(int(n)+96) for n in '3 25 2 5 18 3 1 13 16 14 21 13 2 5 18 1 19 1 12 16 8 1 2 5 20'.split()))"
cybercampnumberasalphabet
```

25 numbers, 25 letters, and the first nine read `cybercamp`.

### 2. Count the characters, then fix the wrapping

There is no `{` and no space in the result, because the scheme has no number for
either: it only covers letters. The body is therefore written as one word,
`numberasalphabet`, and the wrapping comes from the flag format:

```
cybercamp{numberasalphabet}
```

That is the flag.

**The wrong move, named as a step:** starting the alphabet at zero. It is one
extra character of arithmetic (`+97` instead of `+96`) and it shifts every
letter by one, including the prefix:

```
$ python3 -c "print(''.join(chr(int(n)+97) for n in '3 25 2 5 18 3 1 13 16 14 21 13 2 5 18 1 19 1 12 16 8 1 2 5 20'.split()))"
dzcfsdbnqovncfsbtbmqibcfu
```

The prefix check kills it in one second. That is why the check is the prefix and
not the whole line: you do not need to decide whether the body looks like English
before you know the shift is right.

## Why it works

One number, one letter, fixed by the numbering convention. The convention is the
only real content here, and `a` = 1 is the one you meet in puzzle books, which
is why off-by-one is the standard failure.

The habit: convert and look at the prefix before judging the body. A wrong start
looks exactly like a hard puzzle until you check the thing you already know.

## Exercise (optional)

Write your own name in numbers under `a` = 1. If it contains a space, you will
find the limit of the scheme: there is no number for it, which is why the flag
body above had to be one word.
