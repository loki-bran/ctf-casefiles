# Crypto 6: every number is one character

## What to do

- Thirty-two numbers, one per character. Turn them into the flag.
- `python3` is the only tool you need.

## What you have

- the numbers, in order:

```
99 121 98 101 114 99 97 109 112 123 85 110 97 109 97 110 101 114 97 112 97 114 97 114 101 115 99 111 110 100 101 125
```

- the flag format `cybercamp{...}`.
- no key. Every number stands alone.

## In plain words

A computer stores a character as a number. There is a fixed table, and the
common one starts at 65 for capital `A`, 97 for lowercase `a`, and 123 for `{`.
The row above is a sentence written in that table, one number per character,
spaces between them.

```
   99   121   98   101   114   ...
    c    y     b    e     r    ...
```

No arithmetic, no shift, no alphabet counting. Look the numbers up.

## Steps

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are what the machine prints back.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

### 1. Convert each number to a character

```
$ python3 -c "print(''.join(chr(int(n)) for n in '99 121 98 101 114 99 97 109 112 123 85 110 97 109 97 110 101 114 97 112 97 114 97 114 101 115 99 111 110 100 101 125'.split()))"
cybercamp{Unamanerapararesconde}
```

That is the flag, braces included: this table has entries for `{` and `}`, so
unlike the letter-index rooms nothing has to be added by hand.

### 2. Read the capital letter as a capital

The eleventh number, `85`, is a capital `U`. It is not a mistake and it is not a
shift of the lowercase `u` (117): the data says 85, so the flag carries a
capital. Copy what the bytes say.

**The wrong move, named as a step:** lowercasing the result to make it look
tidier. The table distinguishes 85 from 117, so that edit is a claim the data
does not support, and it is the kind of "cleanup" that turns a correct decode
into a wrong answer with no error anywhere.

## Why it works

One number, one character, no key material at all. This is the plainest encoding
in the set, and it is the one to recognise first, because the same shape comes
back in Crypto 7 with a different flavour.

The habit: convert first, then look. There is nothing to solve here, and hunting
for a hidden layer under a working decode is how an hour disappears.

## Exercise (optional)

Change one number and see the table do its work. `85` is `U`; `117` is `u`:

```
$ python3 -c "print(chr(85), chr(117))"
U u
```

Now reread the flag with the lowercase version and notice that you can tell,
without a computer, which one the data actually encoded.
