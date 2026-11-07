# P3: the program asks your name and prints the flag only if it is authorized

## What to do

Get `p3` to print a line starting with `flag: `. Then paste that string into
`submit.py`. It answers `MATCH` or `NO MATCH` and nothing else.

You get the built program. You do not get the source tonight: the source is
the answer, and it lives in `answers/p3/` which you are asked not to open
until you have stopped on your own. If the binary will not run on your
machine (it is Linux x86-64), the source and the exact build line are there,
and opening it costs you the puzzle.

Cost: ten minutes to a couple of hours of your own machine. You need `python3`
and a terminal. No network, no downloads, no debugger.

This is the first file in this repo you can fail. P1 and P2 are walkthroughs
that print the answer; here nothing tells you you are done except the box.

## What you have

- `p3` — the target. Run it from this folder: `./p3`. It asks for your name.
- `submit.py` — hand it your answer: `python3 submit.py 'p3{...}'`. It stores
  a hash, not the string, so it cannot leak the answer and a near miss tells
  you nothing.
- `answers/p3/` — the source, the flag, and a written solution. Off limits
  until you have stopped and written down where.

## In plain words

The program reads one line from you, hands that line to a printing function
as if the line were the print instructions rather than the thing to print,
and then checks a variable that no line in the program ever sets. Two moves:
make the printer treat part of your line as instructions, and use that to
write the variable.

## What this card is, honestly

The flag is not sealed. It is a readable file in `answers/p3/`, and the
program itself has to read it to print it. Anyone can cheat this in ten
seconds. The card is not pretending otherwise, because a local puzzle cannot
be sealed from the person running it.

What the card is for: every other file in this repo hands you the break
already taken apart, so none of them can tell me or you where a reader
actually stops. This one can.

When you stop, write down the line you stopped at and what you expected it to
do. That sentence is worth more to me than the flag.

## One nudge, no content

The bug is on one line and it is not the line that reads your name.
