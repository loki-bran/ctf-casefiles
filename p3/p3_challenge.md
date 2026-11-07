# P3: the program asks your name and prints the flag only if it is authorized

## What to do

Get `p3` to print a line starting with `flag: `. Paste that string into
`submit.py`. It answers `MATCH` or `NO MATCH` and nothing else.

Cost: ten minutes to a couple of hours of your own machine. You need `python3`
and a terminal. No network, no downloads, no debugger.

This is the first file in this repo you can fail. P1 and P2 are walkthroughs
that print the answer; here nothing tells you you are done except the box.

## What you have

- `p3` — the target, a Linux x86-64 binary. Run it from this folder: `./p3`.
  It asks for your name.
- `submit.py` — hand it your answer: `python3 submit.py 'p3{...}'`. It stores
  a hash, not the string, so it cannot leak the answer and a near miss tells
  you nothing.
- `answers/p3/` — the source, the flag, and a written solution. Off limits
  until you have stopped and written down where.

## In plain words

A normal program is told *print this text*. This one is told *do whatever the
text says*, and the text is whatever you typed. So your line is not printed
at you, it is obeyed.

After the printing, the program checks a variable that no line in the program
ever sets. Two moves: get the printer to treat part of your line as
instructions, and use that to write the variable.

## One nudge, no content

The bug is on one line and it is not the line that reads your name.

When you stop, write down the line you stopped at and what you expected it to
do.
