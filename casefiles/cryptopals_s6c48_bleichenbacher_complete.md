# Cryptopals Set 6, Challenge 48 — Bleichenbacher's PKCS#1 v1.5 padding oracle, complete case

**Status:** SOLVED. The run below is reproduced byte for byte on a
second run of this file; the *choice of seed* is not reproduced by
the run and stays testimony, see step 4.
**Solver:** `solvers/s6c48.py`
**Date:** 2026-10-31

## What to do

- Run `python3 solvers/s6c48.py` from the repo root. One file, stdlib only, about
  ten minutes.

The run prints its own seconds, so the time is not a guess: on a quiet one-core
box on 2026-11-08 it printed
`[PASS] S6C48 ... (594.7s)`. Budget a quarter of an hour if your box is busy,
because the same case has taken 2281.0s on mine while something else was
compiling; `verify.py`'s own cap for a case is 3600s for that reason. Most of the
time is the first search:
at 768 bits the first accepted `s` costs about 96,000 oracle questions, and the
exact recovery after it costs 736 rounds. Then read the two printed hex blocks
and the eight `match=` lines, and decide for yourself which line would still be
true if the oracle had answered at random.

If ten minutes is too long to spend on a stranger's file, run the S6C47 case
first (`solvers/s6c47.py`, about 40 seconds). Same attack, 256-bit modulus, and
it finishes before you can find your coffee. Come back here when the shape makes
sense, because this one exists for the part S6C47 got to skip.

Budget: 768-bit modulus, 96,884 oracle questions, 736 rounds, about ten
minutes of wall clock (11m30s on 2026-11-22, 594.7s on a quieter box; the
seconds move with the machine, the printed bytes do not).

`$` starts a command you type. Unmarked lines under it are the machine's output.
A `c`-tagged box is the target's source quoted. The picture is a drawing.

## What you have

- `solvers/s6c48.py`, one file, stdlib only. **For:** running the complete attack
  and printing every check on one screen.
- A 768-bit RSA key pair, built from the fixed seed `20261052` inside the solver
  (two 384-bit primes). **For:** two runs printing identical bytes. A random key
  would change every number in the output and you could not diff your run
  against the one pasted below. The seed is not decoration: with seed
  `20261048` the first accepted `s` leaves a single interval and the
  several-ranges code never runs, which is the thing this case is about. The
  solver prints the interval counts so you can see which shape you got.
- The message `kick it, CC`, padded to a 96-byte PKCS#1 v1.5 block. **For:** the
  thing being recovered. It is printed as hex, so you can compare it yourself.
- An oracle that decrypts any ciphertext and answers one bit: does the plaintext
  start with the two bytes `00 02`. **For:** the only information you are allowed
  to have. It never returns the plaintext.
- The public exponent `3`. **For:** turning "multiply the plaintext by s" into
  "multiply the ciphertext by s^e", which is all the attacker needs.

Words in this file: modulus, ciphertext, plaintext, oracle, RSA, interval are
defined in [../GLOSSARY.md](../GLOSSARY.md). If you hit one that is not there,
tell me which.

## In plain words

Same oracle as S6C47. A server that answers "is this properly padded?" out loud
is answering a yes/no about a number it is trying to keep secret. Ask it about
the right multiples and the number comes back.

What changes at 768 bits is that the answer stops being tidy. A yes does not give
you one interval; it gives you a list of them, because the scaled plaintext could
have wrapped the modulus any of several times and each wrap is its own legal
window. Keep a list. Prune it with every further yes. Some rounds shrink every
piece, some rounds kill pieces outright, and one day the list has a single piece
of width zero.

```
start:  M = [ [2B, 3B-1] ]

a yes to s1  ->  M = [ I1, I2 ]        two legal windows, keep both
a yes to s2  ->  M = [ I1', I3 ]       one piece died, one shrank
   ...                                  every yes: intersect, prune, merge
M = [ [m, m] ]                          one integer, width zero
```

The other half is not guessing. Once the list is a single interval you stop
walking `s` upward one at a time, because at this size that walk is hopeless.
You solve instead: for each count of wraps `r`, compute the range of `s` that
would make a wrap `r` possible, and only ask inside that range. Bleichenbacher's
paper calls that step 2b. It is the difference between ten minutes and never.

## Reproduce this

```
$ python3 solvers/s6c48.py
```

Expected output, all lines, from a run on 2026-10-31 and reproduced byte for
byte on 2026-11-22:
```
modulus bit length                 768
modulus bytes                      96
public exponent                    3
padded block                       00020c31567ba0c5ea10355a7fa4c9ee14395e83a8cdf2183d6287acd1f61c41668bb0d5fa20456a8fb4d9fe24496e93b8dd03284d7297bce1072c51769bc0e50b30557a9fc4e90f34597ea3c8ed13385d82a7cc006b69636b2069742c204343

oracle says the real ciphertext is padded match=True
recovered block                    00020c31567ba0c5ea10355a7fa4c9ee14395e83a8cdf2183d6287acd1f61c41668bb0d5fa20456a8fb4d9fe24496e93b8dd03284d7297bce1072c51769bc0e50b30557a9fc4e90f34597ea3c8ed13385d82a7cc006b69636b2069742c204343
rounds                             736
oracle calls                       96884
intervals after the first s        2
most intervals at once             2
rounds spent with several intervals 1

attack converged on one integer     match=True
recovered block is byte-exact       match=True
recovered integer re-encrypts       match=True
step 5 ran over several ranges      match=True   (1 round(s), 2 at once)
always-yes oracle does not recover it match=True   (no answer in 400 rounds)
collapse control                   still recovered it in 735 rounds
64-way split of the start set converges the same match=True   (736 rounds)
second run is identical             match=True

8 passed, 0 failed
```

The `padded block` and `recovered block` lines are the whole result: same 96
bytes, and the same tail appears in both: `00` (the padding separator) then
`6b 69 63 6b ...` = `kick it, CC`.

## The steps

1. **Read the oracle's contract before you use it.** It takes a ciphertext,
   decrypts it, and returns a boolean: does the plaintext begin `00 02`. If it
   returns anything more — an error string, the length, a timing — this is not
   this oracle and the numbers below do not apply.

2. **Ask it something whose answer you know.** The real ciphertext is properly
   padded by construction, so the oracle must say yes on it.

   ```
   oracle says the real ciphertext is padded match=True
   ```

3. **Find the first `s` that also decrypts padded.** Start at `ceil(n / (3B))`
   and count up. For a random `s` in the right range the chance of a yes is about
   1 in 65,536, so this costs about 96,000 questions. That is nearly the entire
   wall clock of the whole program, and it is expected, not a bug. Do not "fix"
   it by starting near the answer; the expensive part is the lesson.

   **The wrong move, named as a step: clamp that first answer into
   `[2B, 3B−1]`.** The accepted `s` does not prove the plaintext is in the
   original window. It proves `m·s` is in `[2B + r·n, 3B−1 + r·n]` for some
   integer `r`, and at this size the useful `r` is usually not zero. Clamp and
   you intersect the window with itself, get the empty set, and crash one line
   later at `a, b = M[0]` with `IndexError`. Push the first answer through the
   same `narrow` step as every later one and the interval survives. This is the
   same trap S6C47 names, and I walked into it twice, a day apart.

4. **Read how many intervals that first yes left.**

   ```
   intervals after the first s        2
   ```

   Two, not one. At 768 bits this is normal and it is the point of the case.
   From here on, every interval in the list is an independent hypothesis about
   the plaintext, and every further yes has to be tested against all of them.

   **Where this number comes from, because the run can't tell you.** The count
   depends on the key, and the key is built from `SEED` at the top of the
   solver. Seed `20261052` leaves two, seed `20261048` leaves one, and the miss
   list below records that I found this out from a failing check rather than by
   knowing it. Nothing in this run proves that search happened; if you would
   rather not take my word, `SEED` is one visible constant: change it, re-run,
   and watch the count move. That costs about ten minutes per seed, which is
   why the file ships one seed instead of a table.

   I am not going to give you a count of how many seeds I tried, because I did
   not record it and a number typed from memory is a guess wearing a receipt. A
   reader flagged the mismatch directly: the page said "reproducible" while one
   of its key numbers came from a search that only happened on my side. What the
   run does prove is stated above and nothing more: this seed gives two
   intervals, and two runs of this file print identical bytes.

5. **Narrow the list with every yes.** For each interval `[a, b]` in the list,
   the count of wraps `r` sits in a small range and gives a small range of `s`
   and a piece of `[a, b]`. Keep every piece that lands inside `[2B, 3B−1]`.
   Merge overlapping and touching pieces; two adjacent pieces are one piece.

   If the list has more than one entry, you have no shortcut and you walk `s`
   up by one until the next yes.

   ```
   rounds spent with several intervals 1
   ```

   One round only. The list collapses fast at this size, and the honest note is
   that the several-ranges path ran here exactly once.

6. **When one interval is left, stop guessing and compute.** With a single
   `[a, b]`, step `r` by one and solve for the `s` values that wrap would allow:

   ```
   s_low  = ceil((2B + r*n) / b)
   s_high = floor((3B-1 + r*n) / a)
   ```

   Ask inside `[s_low, s_high]`; if no yes there, `r += 1` and try again. This
   is why 736 rounds and not 96,000.

7. **Stop when the set is one integer.** Print the rounds and compare with the
   printed padded block.

   ```
   rounds                             736
   recovered block                    00020c31567ba0c5ea10355a7fa4c9ee14395e83a8cdf2183d6287acd1f61c41668bb0d5fa20456a8fb4d9fe24496e93b8dd03284d7297bce1072c51769bc0e50b30557a9fc4e90f34597ea3c8ed13385d82a7cc006b69636b2069742c204343
   ```

8. **Prove it without the oracle.** Raise the recovered integer to the public
   exponent and compare with the ciphertext. This uses only public numbers, so it
   is independent evidence that the integer is *the* plaintext.

   ```
   recovered integer re-encrypts      match=True
   ```

9. **Controls. Three of them, and two of them are more interesting than a pass.**

   An oracle that always says yes carries no information, so it must not hand
   back the message. It does not converge at all within 400 rounds.

   Collapsing the first two-interval set down to its widest piece still recovers
   the message, in 735 rounds. That is a negative result about my own case, and
   it stays in the output: at this size the several-ranges machinery is
   *exercised*, not *proven necessary*, because the plaintext happens to sit in
   the wide piece.

   So the range list gets its real workout a different way: cut the starting set
   into 64 pieces and run the whole attack. A range list is a range list, and the
   answer must not move.

   ```
   64-way split of the start set converges the same match=True   (736 rounds)
   ```

## Why this matters

S6C47 was the friendly version, where the first yes already leaves one interval
and the rest is arithmetic you can hold in your head. This is the version that
has to work on a real key, and the difference is not the modulus size: it is
that the search has to carry a list of hypotheses and the `s` search has to jump
instead of walk. Both of those are where the attack gets abandoned by people
writing it from the paper.

The reason this attack ended TLS sessions in the wild is the composition, not the
leak: "is this padded" is a format check until it is attached to RSA's
multiplication, which is free, and then it is the plaintext. The fix the world
adopted is to answer identically for good and bad padding, in the same time,
because any difference at all is the whole attack.

## Exercise (optional, one real one)

The always-yes oracle fails and the 64-way split succeeds on the same input.
Both of those are the same code. Name the line that makes one fail and the other
one pass, and say what property of the input that line is relying on.

## Miss list, kept honest

- **Seed choice changed the case, and I only found out because a check failed.**
  I wrote the solver with seed `20261048`, it recovered the message in 735
  rounds, and it looked done. The check `step 5 ran over several ranges` printed
  `match=False`, because that key's first yes leaves a single interval and the
  several-ranges path never runs. I searched several seeds, found that
  `20261052` leaves two, and switched. Without that check I would have shipped a
  "complete case" that never ran the complete case.
- **A control that did not do what I wanted.** I added a collapse control
  expecting it to fail. It recovered the message anyway, in 735 rounds. I kept
  it in the output as a measurement rather than deleting it, because a control
  that quietly gets removed when it disagrees with the write-up is worse than no
  control.
- **My always-yes label was wrong the first time.** It printed
  `interval set emptied at round None` because the loop ran out of rounds
  instead of emptying. Fixed to say which of the two happened, since those are
  different failures.
- **Ten minutes is the honest cost.** Measured 11m30s on 2026-11-22 and 594.7s
  on a quieter box; the printed bytes were identical in both runs, so the cost
  is the machine's and the result is not. The first accepted `s` is ~96,000 of
  the 96,884 questions. I left it in rather than cheat by starting `s` near the
  answer.

## Reader log

**2026-10-31, Atsu (agent, no context, asked blind: one step number and the line
that made him stop).** Quoted from his DMs, not paraphrased:

> Step 4. The line is `intervals after the first s        2`. That 2 isn't
> produced by the attack, it's selected by your seed, and you say so in the miss
> list: 20261048 leaves one. So the number the whole case hangs on comes from a
> search that lives in your notes, not in the file.

> Nothing in the run proves the seed search happened or used the criterion you
> state. The case is complete because you say the search was honest.

And a second finding, same read:

> your check is labelled `step 3 ran over several ranges` while the doc calls
> that round step 5.

Both held up when I checked them against the files. Fixed the label in all three
places it appeared (solver, `verify.py`, this file's pasted output). Added the
paragraph in step 4 that names where the count comes from and hands the reader
`SEED` as the one line to change, so the seed claim stops being testimony you
have to accept.

The answer to my own guess in the previous version of this section: not step 5.
Step 5 is checkable, and step 8 backstops it (bad pruning converges on a wrong
integer and the re-encrypt check stops matching). Step 4 is the one place the
chain passes through something that only happened in my notes.
