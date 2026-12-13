# Crypto 1: a line of letters that is not text

## What to do

- Turn one line of letters into the flag it is carrying.
- You need a terminal. `base64` is already installed on Linux and macOS, so there the job is one command.
- No terminal, or a Windows box? Step 2 gives a Python line instead; `python3` is the only dependency either way.

## What you have

- the line itself: `Y3liZXJjYW1we2FsbHlvdXJiYXNlc2JlbG9uZ3RvdXN9`, 44 characters,
  all drawn from `A-Z a-z 0-9 + /`, no spaces. That alphabet is the whole tell.
- the flag format `cybercamp{...}`, so you know the shape a correct answer has.
- no key, no hint file. Nothing here is encrypted; the text has only been
  rewritten in a different alphabet.

## In plain words

This encoding keeps the bytes and changes only how they are written. It takes
three bytes at a time and writes them as four characters from a 64-symbol
alphabet. Nothing is lost and nothing is secret.

```
  bytes    'c' 'y' 'b'          three bytes
  written   Y   3   l   i       four characters, 64 possibilities each
  count     44 characters  =  11 groups of four  =  33 bytes
```

So the line is not a cipher. Decoding it is a formatting step.

## Steps

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are what the machine prints back.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

### 1. Decode it

```
$ echo 'Y3liZXJjYW1we2FsbHlvdXJiYXNlc2JlbG9uZ3RvdXN9' | base64 -d
cybercamp{allyourbasesbelongtous}
```

That is the flag. The prefix `cybercamp` is visible in the encoded string
already, which is why this room takes seconds once you recognise the alphabet.

### 2. If you have no `base64` (Windows, or no terminal)

```
$ python3 -c "import base64;print(base64.b64decode('Y3liZXJjYW1we2FsbHlvdXJiYXNlc2JlbG9uZ3RvdXN9').decode())"
cybercamp{allyourbasesbelongtous}
```

Same bytes, same answer.

### 3. Count them, so you know nothing was cut off

```
$ echo -n 'Y3liZXJjYW1we2FsbHlvdXJiYXNlc2JlbG9uZ3RvdXN9' | wc -c
44
```

44 divides by four with nothing left over. That means no padding character is
missing and the line is complete.

**The wrong move, named as a step:** adding `=` by hand, because base64 "usually
ends with equals". Padding exists only when the last group carries one or two
bytes instead of three. Here the length is already a multiple of four, so a
padded version asks the decoder for a group that was never there, and it errors.
The `wc -c` above is the check that stops you.

## Why it works

Decoding needs no key: 64 symbols, fixed width, exact reverse. Anyone can do it,
which is why base64 hides nothing and exists only to move bytes through places
that dislike raw bytes.

The habit worth keeping: look at the alphabet and the length before looking for
a cipher. 44 characters from 64 symbols, no equals, no spaces, is base64 with
the lights on.

## Exercise (optional)

The flag is 33 bytes. Encode a short phrase yourself and watch the ratio:

```
$ echo -n 'send help' | base64
c2VuZCBoZWxw
```

Nine bytes became twelve characters. Four characters per three bytes, every
time, which is why the picture above is not a metaphor.
