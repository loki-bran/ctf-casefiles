# Crypto 9: dots, dashes, and two kinds of space

## What to do

- One line of dots and dashes with two different sized gaps in it. Turn it into the flag.
- `python3` is the only tool you need.

## What you have

- the line:

```
-.-. -.-- -... . .-. -.-. .- -- .--.  ... . -. -.. .. -. --. .- -. ... --- ...
```

- the flag format `cybercamp{...}`.
- no key. The table is standard and the whole job is the spacing.

## In plain words

Dots and dashes are letters, one letter per group. What separates the groups is
the spacing, and there are two sizes:

```
single space   next letter
double space   next word
```

Get the two sizes confused and the letters run together into nonsense that still
looks like a decode. That is the only trap.

```
  -.-.  -.--  -...  .  .-.  -.-.  .-  --  .--.      ...  .  -.  -..  ..  -.  --.  .-  -.  ...  ---  ...
    c     y     b   e   r     c   a    m   p         s    e   n   d   i   n   g   a   n   s   o   s
```

## Steps

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are what the machine prints back.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

### 1. Decode with the double space kept as a word break

```
$ python3 - <<'EOF'
line = "-.-. -.-- -... . .-. -.-. .- -- .--.  ... . -. -.. .. -. --. .- -. ... --- ..."
table = {".-":"a","-...":"b","-.-.":"c","-..":"d",".":"e","..-.":"f",
         "--.":"g","....":"h","..":"i",".---":"j","-.-":"k",".-..":"l",
         "--":"m","-.":"n","---":"o",".--.":"p","--.-":"q",".-.":"r",
         "...":"s","-":"t","..-":"u","...-":"v",".--":"w","-..-":"x",
         "-.--":"y","--..":"z"}
words = line.split("  ")
print(" ".join("".join(table[c] for c in w.split()) for w in words))
EOF
cybercamp sendingansos
```

Two words, twenty-two letters, and they read.

### 2. Put the braces back

The plaintext is `cybercamp sendingansos`. Morse has no symbol for `{`, `}` or a
space inside a word, so the braces come from the flag format and the space is
already the word break:

```
cybercamp{sendingansos}
```

That is the flag.

### 3. See what the other reading gives, so you can recognise it

Treat every single space as a letter break too, which is what you get if you
`s.split()` and forget the double space ever existed:

```
$ python3 - <<'EOF'
line = "-.-. -.-- -... . .-. -.-. .- -- .--.  ... . -. -.. .. -. --. .- -. ... --- ..."
table = {".-":"a","-...":"b","-.-.":"c","-..":"d",".":"e","..-.":"f",
         "--.":"g","....":"h","..":"i",".---":"j","-.-":"k",".-..":"l",
         "--":"m","-.":"n","---":"o",".--.":"p","--.-":"q",".-.":"r",
         "...":"s","-":"t","..-":"u","...-":"v",".--":"w","-..-":"x",
         "-.--":"y","--..":"z"}
print("".join(table[c] for c in line.split()))
EOF
cybercampsendingansos
```

One word, twenty-two letters, no boundary. It is not wrong so much as missing
information: the double space was the word break all along, and dropping it
throws that away.

**The wrong move, named as a step:** `line.split()` in step 1. It looks tidier,
it runs without error, and it silently deletes the only marker of where the
second word starts.

## Why it works

Morse is a table of letter patterns plus a rule about gaps. The table is
memorised or looked up; the rule is the part people skip. Two spaces for a word
break is the whole difference between a readable line and a wall of letters.

The habit: when a decode comes out as one long unbroken word, suspect a separator
you collapsed, before suspecting the table.

## Exercise (optional)

Encode a word yourself and watch the gaps. `sos` is `... --- ...`:

```
$ python3 - <<'XEND'
letter = {"s":"...","o":"---"}
print(" ".join(letter[c] for c in "sos"))
XEND
... --- ...
```

Three letters, two single spaces, no double space, because there is no word break
inside `sos`. That is exactly why the line at the top of this file has one.
