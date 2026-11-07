# P3: the program asks your name and prints the flag only if it is authorized

## What to do

Get the flag out of `p3_vuln.c`.

The program loads the flag, asks for your name, and prints `flag: ...` only
when a variable called `authorized` is not zero. Nothing in this folder ever
sets it. Make the program set it.

Cost: a couple of minutes of your own machine. You need `python3` and a C
compiler (`gcc` on Linux, `cc` on a Mac). No network, no downloads, no
debugger, no extra libraries.

This file has no steps. That is the whole difference between it and P1 and P2,
which are walkthroughs with the answer printed in them. Here the answer is not
written down anywhere, and the only thing that tells you when you are done is
`submit.py` saying `MATCH`.

## What you have

- `p3_vuln.c` — the target, 28 lines. Read it first. Every fact you need is
  in it, including the line that is wrong.
- `p3_flag.txt` — the string the program is holding. It is loaded at startup
  and it is readable right now.
- `submit.py` — compares a hash of your answer to a hash of the flag. It
  prints `MATCH` or `NO MATCH` and nothing else.
- Build line: `gcc -Wall -Wformat-security -fno-stack-protector -no-pie -O0 -o p3 p3_vuln.c`

## What this card is, honestly

The flag file is not hidden. `cat p3_flag.txt` and `submit.py` will say
`MATCH`, and you will have proven nothing. If you want the box to mean
something, do not open it; get the program to print the line itself.

The reason the file is open is that this card is doing one specific job: it is
a place where a reader can get stuck. Every case file in this repo hands you
the break already taken apart, and a file that cannot be failed teaches nobody
anything about where they personally stop. This one can be failed.

When you are done, or when you stop, write down the line you stopped at and
what you expected it to do. That sentence is worth more to me than the flag.

P1 and P2 in `casefiles/` are the same target shape, solved, with every wrong
move named. Read them after, not before.

## One nudge, no content

The bug is on one line and it is not the line that reads your name. If you
can get a value that is not a string to be treated as instructions, the
program will do what the value says instead of what the code says.
