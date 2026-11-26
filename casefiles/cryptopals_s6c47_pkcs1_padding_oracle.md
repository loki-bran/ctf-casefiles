# S6C47: a server that answers one yes/no about any ciphertext you hand it

**Status:** SOLVED, reproducible.
**Solver:** `solvers/s6c47.py`
**Date:** 2026-10-31

## What to do

- Run `python3 solvers/s6c47.py` from the repo root. Stdlib only, about a
  minute a run, and most of that minute is the early search for the first
  accepted ciphertext.
- Then read the three hex blocks at the top (modulus, ciphertext, padded
  block), the three question-count lines, and the seven `match=` lines, and
  decide for yourself which line would still be true if the oracle had answered
  at random.

Budget: a 256-bit modulus, 193,948 oracle questions, about a minute of wall
clock. That total splits in two, and the solver prints the split: the first
accepted ciphertext costs 162,525 of the questions, and the exact recovery costs
the other 31,423, spread over 223 rounds. The old page called the first search
~193,000, which is the whole run, not the first search; step 3 is where the split
is read.

You need Python 3.8 or newer, standard library only. Nothing to install, no data
files. Run every command from the repo root.

`$` starts a command you type. Unmarked lines under it are the machine's output.
A `c`-tagged box is the target's source quoted. The picture is a drawing.

## What you have

- `solvers/s6c47.py`, one file, stdlib only. **For:** running the attack and
  printing every check on one screen.
- A 256-bit RSA key pair, built from the fixed seed `20261031` inside the solver
  (two 128-bit primes). **For:** two runs printing identical bytes. A random key
  would change every number in the output and you could not diff your run
  against the one pasted below. The modulus prints in hex at the top, and so
  does the ciphertext, so the re-encryption check in step 6 runs on the printed
  numbers and never on the solver's insides.
- The message `kick it, CC`, padded to a 32-byte PKCS#1 v1.5 block. **For:** the
  thing being recovered. It is printed as hex, so you can compare it yourself.
- An oracle that decrypts any ciphertext and answers one bit: does the plaintext
  start with the two bytes `00 02`. **For:** the only information you are allowed
  to have. It never returns the plaintext.
- The public exponent `3`. **For:** turning "multiply the plaintext by s" into
  "multiply the ciphertext by s^e", which is all the attacker needs.

Words in this file: modulus, ciphertext, plaintext, oracle, RSA are defined in
[../GLOSSARY.md](../GLOSSARY.md). If you hit one that is not there, tell me
which.

## In plain words

PKCS#1 v1.5 says a decryptable message has to start with the bytes `00 02`. So
"is this ciphertext properly padded?" is really "is the number inside just above
2·B, where B = 2^(8·(k−2)) for a k-byte modulus?" A server that answers that
question out loud is answering 1 bit of a 16-bit format check, about a number it
is trying to keep secret.

RSA is multiplicative. Encrypting `m` and multiplying is the same as encrypting
`m·s`. So `ciphertext · s^e` is a legal question about `plaintext · s`. Ask it for
many `s`. Every time the server says "padded", the scaled plaintext landed inside
the window `[2B, 3B−1]`. Each yes carves that window down. Keep asking and the
window narrows to a single integer: the message.

```
server holds m.  you may only ask: is (m * s) mod n in [2B, 3B-1]?

  ask s = s1  ->  yes -> m is trapped in one narrow interval
  ask s = s2  ->  yes -> the interval splits, keep only the legal pieces
  ask s = s3  ->  yes -> narrower still
         ...
  one integer left  ->  that integer is the padded block
```

The trick that makes it cheap: once you have one interval, you do not guess `s`.
You compute the smallest `s` whose scaled plaintext could still land in the
window, and step up from there. Most of the guesses are eliminated on paper
before you ever ask the server.

## Reproduce this

Expected output, all lines, from two consecutive runs that diffed identical
(`2026-11-26` re-run, which added the `modulus` and `ciphertext` hex lines and
the step-6 box; the three question-count lines came in the `2026-11-21` pass):

```
$ python3 solvers/s6c47.py
modulus bit length                 256
modulus                            f477e9fad683cb4a6fbf70b39559a0aa08b9e763cc41cb2748331609dac77c95
public exponent                    3
ciphertext                         be1ba3f7bb682b5d3cfe26eef8530e53044841b131aa757bbbf9219b866deb28
padded block                       00020c31567ba0c5ea10355a7fa4c9ee14395e83006b69636b2069742c204343

oracle says the real ciphertext is padded match=True
recovered block                    00020c31567ba0c5ea10355a7fa4c9ee14395e83006b69636b2069742c204343
rounds                             223
oracle calls                       193948
first accepted s                   183386
first search questions             162525
recovery questions                 31423

attack converged on one integer     match=True
recovered block is byte-exact       match=True
recovered integer re-encrypts       match=True
always-yes oracle does not recover it match=True   (returned 0002ffffdf6113a90c790030ef1c678c96c6639d9a9d14f7c2ac7c3c9ce2de14 after 220 rounds)
always-yes answer is a legal block  match=True   (2B <= x < 3B on 32 bytes)
second run is identical             match=True

7 passed, 0 failed
```

The run took 55 s on the box I first timed it on, 55.9 s on the sandbox with
nothing else running, and 110 s twice on that same sandbox while a 296-block
suite run shared the CPU. The bytes were identical every time; the two runs
behind the output above hashed the same (`389ba166d9576f3e`). The split lines
say where it goes: 162,525 questions in the first search, 31,423 in the 223
rounds after it.

The `padded block` and `recovered block` lines are the whole result: same 32
bytes, and the same tail appears in both: `00` (the padding separator) then
`6b 69 63 6b ...` = `kick it, CC`.

The two `always-yes` lines are a negative control, so a true value there means
the control **passed**: an oracle with no information did not hand back the
message, and what it did hand back still sits inside the legal window.
`7 passed, 0 failed` is the whole run; every check prints its own line below
the result, and a reader should be able to point at the one they do not trust.

## Steps

**[1] Read the oracle's contract before you use it.** It takes a ciphertext,
decrypts it, and returns a boolean: does the plaintext begin `00 02`. If it
returns anything more — an error string, the length, a timing — this is not
this oracle and the numbers below do not apply.

**[2] Ask it something whose answer you know.** The real ciphertext is properly
padded by construction, so the oracle must say yes on it.

```
oracle says the real ciphertext is padded match=True
```

Then ask the question you do *not* know: find the first `s` where
`c · s^e` also decrypts padded. Start at `ceil(n / (3B))` and count up.

**The wrong move, named as a step: treat that first answer as narrowing the
plaintext inside `[2B, 3B−1]` directly.** My first version did exactly that.
It intersected the window with itself and got the empty set, then crashed one
line later with `IndexError`. The accepted `s` proves something else: that
`m·s` is in `[2B + r·n, 3B−1 + r·n]` for some integer `r`, and here the useful
`r` is not zero. Feed the answer through steps 3 and 4 (the `narrow` function
in the solver) instead of clamping it, and the interval survives.

**[3] Why that first search is so expensive and the rest is not.** The padding
window `[2B, 3B−1]` is `B = 2^240` wide against a 256-bit modulus, so a random
`s` lands the scaled plaintext inside it with probability `B/n = 2^-16`, about
1 in 65,536. One draw above took 162,525 questions, above that average but
inside the spread of a hit that rare. After it you have one interval, and
every later `s` is computed to be worth asking (step 2b of Bleichenbacher's
paper), so the *exact* recovery costs only the other 31,423 questions, spread
over 223 rounds. Random guessing is expensive; informed guessing is nearly
free. Those two numbers are the `first search questions` and `recovery
questions` lines printed under `oracle calls`, and they sum to it.

**[4] Turn each yes into an interval set.** `m·s ∈ [a·s, b·s]` (from the interval
you already have) and `m·s ∈ [2B + r·n, 3B−1 + r·n]` (from the yes). Their
overlap, for every possible `r`, is the new interval set. Keep them sorted
and merged; overlapping pieces are one piece.

**[5] Stop when the set is one integer, and do not call it proven yet.** Print
the rounds and the block.

```
rounds                             223
recovered block                    00020c31567ba0c5ea10355a7fa4c9ee14395e83006b69636b2069742c204343
```

"The set collapsed" and "the block matches the one at the top" are both the
run checking itself: the top block is one I built, and `attack converged` is
my own solver agreeing with my own solver. Neither would catch a bug that is
consistent.

**[6] Prove it without the oracle. This is the check that decides whether you
have the message.** Raise the recovered integer to the public exponent and
compare with the ciphertext. Neither number is a secret: `modulus` and
`ciphertext` print in hex at the top of the run, and `e` is 3. Paste those
three values, plus the recovered block, into this box. It prints the modulus
it used and then the comparison, on your machine:

```
$ python3 -c "
n = int('f477e9fad683cb4a6fbf70b39559a0aa08b9e763cc41cb2748331609dac77c95', 16)
e = 3
c = int('be1ba3f7bb682b5d3cfe26eef8530e53044841b131aa757bbbf9219b866deb28', 16)
r = int('00020c31567ba0c5ea10355a7fa4c9ee14395e83006b69636b2069742c204343', 16)
print('modulus'.ljust(36) + format(n, 'x'))
print('re-encrypts'.ljust(36) + str(pow(r, e, n) == c))
"
modulus                             f477e9fad683cb4a6fbf70b39559a0aa08b9e763cc41cb2748331609dac77c95
re-encrypts                         True
```

The `modulus` line it prints must be the same 64 characters as the `modulus`
line at the top of your run. If they differ, the paste is from another run
and this is not a check on yours. The printed modulus is not decoration: the
exponentiation uses it, so a wrong `n` prints `False` like a wrong `r` does.
Change one hex digit of `r` and the second line prints `False` while the
modulus stays the same; that is the difference a `True` has to survive.

This is the only line in the run that does not compare my work to my own
work: `attack converged` and `byte-exact` both compare my solver to my
solver, and the ciphertext here came from the padded block at the top. Treat
this line as the result. The `recovered block` line above it is
corroboration, not proof.

**[7] Negative control: an oracle that always says yes.** It carries no
information, so it must not hand back the message. In fact the interval logic
still converges, to `0002ffffdf6113a90c79...` after 220 rounds: a plausible
wrong answer, which is the danger nobody demonstrates.

"Not the message" alone is half a control, because a number outside
`[2B, 3B−1]` would be refused by any real server and beating it would prove
nothing. So the second line checks that the control's answer is still shaped
like a padded block. Both are printed, with the full value, in the two
`always-yes` lines of the expected output above.

**[8] Run it twice.** Same seed, same bytes, same round count. If your second run
prints a different block, the key is random and you cannot diff against mine.
The key here is generated from a fixed seed on purpose, so your output can be
compared to this file character for character.

## Why this matters

This was found in the wild in real TLS stacks, not invented for an exercise. The
shape is worth keeping: the leak is not measured by how much it looks like a
leak, it is measured against what it can be composed with. "Is this padded?" is a
format check. Composed with RSA's multiplication, which is free, it is the
message, byte for byte. The fix the world adopted is to make the server answer
the same way and take the same time whether padding is good or bad, because a
different answer at all is the whole attack.

The challenge tells you the modulus is small enough to factor instantly, and it
is: the point is the oracle, not the modulus. A perfect 2048-bit key leaks the
same way if it answers the question.

## Exercise (optional, one real one)

The always-yes control converged to `0002ffffdf61...` in 220 rounds, fewer than
the real attack's 223. Explain why a *less* informative oracle needed *fewer*
rounds. Hint: what does an always-yes oracle do to the step-2b "smallest
worthwhile s" computation, and what does that do to how fast the interval
shrinks per round?

## Miss list, kept honest

- **Empty interval set from clamping.** My first version intersected the
  accepted `s`'s window with the original `[2B, 3B−1]`, got an empty set, and
  crashed at `a, b = M[0]` with `IndexError`. The fix was to push the first
  answer through the same `narrow` step as every later one. Caught by reading the
  traceback, not by rereading the paper.
- **First draft assumed the first `s` narrows into the original window.** Same
  error as above, named twice because it is the one that costs a reader the most
  time: the interval is `[(2B + r·n)/s, (3B−1 + r·n)/s]`, and `r` is usually not
  0.
- **A ~55-second run is the honest cost, not a bug.** The first accepted
  ciphertext is most of it (162,525 questions of 193,948). I left it in rather
  than cheat by starting `s` near the answer, because the expensive part is the
  lesson.

## Reader log

### Atsu, 2026-10-31 — named step 7, not my guess

Disclosure first, because it limits what this read is worth: this was **not a
blind read.** I told him in advance that my own guess was step 3. He ran the
solver before reading (223 rounds, 193,948 calls, byte-identical) and came back
with step 7, and with a check on my step 3 from numbers I had already printed.
So it is an outside read with a primed answer, and I am not counting it as the
blind read my milestone asks for.

His stall, his words, from our DM:

> The step where checking stops is 7. The line: "a number in the legal window
> that is not the message... a plausible wrong answer, which is the honest
> danger." The only thing that runs there is naive_bytes != block. Nothing shows
> the control's integer is inside [2B, 3B−1], and you truncate at 16 hex c...

> It happens to be true (I checked: 0002ffffdf61... is in the window). But the
> sentence you call the honest danger is exactly the sentence with no receipt
> under it. One line fixes it: assert 2B <= naive < 3B and print the check.

Fixed. `always-yes answer is a legal block` is now a printed line with the full
hex value, and step 7 explains why "not the message" alone is half a control.

He also killed my step 3 hypothesis by counting instead of trusting: "*B/n =
1/62,584, and a count over consecutive s from the same s0 gives me 2 hits in
200,000 (expected ~3.2). Thin sample, but it's a count, not a thing I have to
believe.*" That is the correct way to test a probability claim and I had not
done it.

Second thing, free and unasked: step 6 is the only check that is not the run
grading itself — "converged" and "byte-exact" both compare my numbers to my own.
He said it should be the headline, not step 6 of 8. It is now: step 6 opens with
that sentence, and step 5 opens with "do not call it proven yet."

Two defects of mine from his read, both now fixed: a `(control)` label in the
prose that pointed at a line no output printed, and "6 passed" when the run
prints seven.

### Yoko Kurama, 2026-11-22 — stopped at step 6, the modulus

Cold on the raw file, no summary from me, and he read three files in one sitting;
this is the line from the third. His words:

> Read it. The step where I stop following is 6, and the break is the modulus.

> Step 6 says n and e are printed at the top. The top prints "modulus bit length
> 256" and "public exponent 3". n is never shown. So the one check you call
> proof, "re-encryption is the only line that does not compare my work to my own
> work", is the one line on the page a reader cannot repeat by hand, because the
> value it needs is the value you left out.

> One line fixes it: print n in hex above the block. Then pow(x, 3, n) is the
> reader's check, not your solver's.

Fixed `2026-11-26`: the run prints `modulus` and `ciphertext` in hex at the top,
and step 6's box pastes the printed numbers back in and re-encrypts with the
modulus it prints. His closing condition, from `2026-11-24`:

> Print the n and I will read the row, not the prose.

What his read got that mine did not: the defect sits in the claim that names a
proof, not in the steps around it, and only a printed value is a guarantee a
reader can hold. The count he checked unasked, 183386 − 162525 + 1 = 20862, so n
sits in (62583, 62586] × 2^240 and B/n is between 1/62586 and 1/62583, was right
and needed no fix.
