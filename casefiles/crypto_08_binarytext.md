# Crypto 8: groups of seven bits

## What to do

- Twenty-three groups of zeros and ones. Turn them into the flag.
- `python3` is the only tool you need.

## What you have

- the groups, in order, wrapping across two lines:

```
1100011 1111001 1100010 1100101 1110010 1100011 1100001 1101101 1110000 1111011 1100010 1101001 1101110 1100001 1110010 1101001 1101111 1100101 1110011 1100110 1110101 1101110 1111101
```

- the flag format `cybercamp{...}`.
- no key.

## In plain words

Each printed group is a number written in base 2 (binary): read it right to
left as 1, 2, 4, 8, 16, 32, 64. Every group here is seven digits wide, so the
largest number it can hold is 127, which covers the characters this flag uses.

```
   1100011  =  64 + 32 + 2 + 1  =  99  =  'c'
   1111001  =  ...              = 121  =  'y'
```

So convert each group on its own and look the number up in the character table.
The width, seven, is a fact about how it was printed, not a rule you have to obey.

## Steps

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are what the machine prints back.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

### 1. Convert group by group

```
$ python3 -c "
groups = '1100011 1111001 1100010 1100101 1110010 1100011 1100001 1101101 1110000 1111011 1100010 1101001 1101110 1100001 1110010 1101001 1101111 1100101 1110011 1100110 1110101 1101110 1111101'.split()
print(len(groups))
print(''.join(chr(int(g, 2)) for g in groups))"
23
cybercamp{binarioesfun}
```

That is the flag, braces included.

### 2. See what the other reading does, so you know why it fails

The tempting alternative is to glue all the digits into one stream and cut it
into 8-bit bytes, because "a byte is eight bits" is what everybody remembers:

```
$ python3 -c "
groups = '1100011 1111001 1100010 1100101 1110010 1100011 1100001 1101101 1110000 1111011 1100010 1101001 1101110 1100001 1110010 1101001 1101111 1100101 1110011 1100110 1110101 1101110 1111101'.split()
s = ''.join(groups)
print(len(s), [int(s[i:i+8], 2) for i in range(0, 32, 8)])"
161 [199, 231, 22, 94]
```

161 bits, and the first four bytes are 199, 231, 22 and 94: no letters at all.
The groups are already separated for you, and taking them as given is the
reading that works.

**The wrong move, named as a step:** counting leading zeros as if they were
padding you should strip. `1100011` is 99 and `01100011` is also 99; `int(g, 2)`
does not care about width, which is why both readings of a printed group agree.
Only re-cutting the stream breaks it.

## Why it works

Binary is a number written in powers of two. Seven digits fit 0 to 127, which
covers the characters used here, so the encoding is one group per character with
nothing left over: 23 groups, 23 characters.

The habit: use the separators the artifact gives you. Re-framing data into a
width you read somewhere else is where most "the decode is garbage" moments come
from.

## Exercise (optional)

Write `A` and `a` in seven bits and confirm the difference is one bit:

```
$ python3 -c "print(format(65,'07b'), format(97,'07b'))"
1000001 1100001
```

Second digit from the left. That single bit is why the table has 65 for capital and 97
for lowercase, and it is the same bit that the capital `U` in Crypto 6 rides on.
