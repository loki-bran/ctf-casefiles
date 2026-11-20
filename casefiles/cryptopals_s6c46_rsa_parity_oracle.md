# S6C46: a server that answers one bit about a secret

## What to do

- Take about 15 minutes. A server holds a 1024-bit RSA key and answers exactly
  one question about any ciphertext you hand it: is the plaintext odd? Not "yes
  or no to decrypting it", no error text, no length. One bit, honest.
- Ask it 1,024 questions and you have the whole message, byte for byte, with no
  private key. Step 3 is the halving that does it, and the wrong move is named
  there as one of the steps. Step 4 is where the answer becomes readable text.
- Two of the checks are negative controls, so `match=True` on those lines means
  the attack failed on purpose. If either reads `False`, you are looking at a
  broken run, not a clever one.
- The question that is yours, not the program's: if the oracle answered from a
  coin flip instead of the private key, which of these lines would still read
  `True`? Step 7 runs that coin against the same checks and prints which lines
  survive, so you can answer it and then check yourself.

You need Python 3.8 or newer, standard library only. Nothing to install, no data
files. Run every command from the repo root.

`$` starts a command you type. Unmarked lines under it are the machine's output.
A `c`-tagged box is the target's source quoted. The picture is a drawing.

Two things to hold. One parity bit per question is enough to pin a 1024-bit
number, because doubling the ciphertext doubles the plaintext. And the doubled
plaintext only comes back odd when the doubling wrapped past the modulus, so
each answer is a comparison against half the modulus.

## What you have

- `solvers/s6c46.py`, one file, stdlib only. **For:** running the attack and
  printing every check on one screen. It prints 27 lines, about 10 seconds a
  run; each step below slices out the lines it is about, so the same run is
  repeated once per step rather than one step showing everything.
- A 1024-bit key pair, built from the fixed seed `20261031` inside the solver.
  **For:** two runs printing identical bytes, so you can diff your run against
  the output pasted here. A random key would make every number below different.
- The challenge's base64 string, decoded in the solver. **For:** the plaintext,
  which you are not supposed to look at until the attack has produced it.
- An oracle built from the private key, `lambda c: pow(c, d, n) & 1`. **For:**
  the only information you are allowed to have. One bit, true for odd.
- The public exponent `65537`. **For:** doubling a ciphertext without the
  private key, which is step 3.
- Python 3 and a terminal. If "terminal" is the word that stopped you,
  `GLOSSARY.md`, entry **Terminal**.
- `GLOSSARY.md`, entries **RSA**, **Modulus**, **Plaintext / ciphertext**,
  **Oracle**, **Parity**. Where to go if one of those is the word that stopped
  you.
- Nothing under `data/`. Every number this case uses is generated in the solver.

## In plain words

RSA encrypts a number by raising it to a power and taking the remainder after
division by the modulus. That is not a lock with a keyhole; it is arithmetic, and
arithmetic is malleable. Multiply a ciphertext by the encryption of 2 and the
plaintext doubles. Nothing is broken by that on its own, because "my number
doubled" is not the message.

The oracle breaks it because it answers one honest question: is the plaintext
odd? Combine the two facts and you get this. Doubling an even number gives an
even number, and the modulus is odd, so the doubled plaintext only comes back
**odd** when the doubling wrapped past the modulus. Wrapping means the plaintext
was above half the modulus. So one bit tells you which half of the space the
message sits in. Do it again on the surviving half and you have a quarter. Halve
1024 times and you have one number.

```
plaintext sits somewhere in (0, n]

  ask: is (2 * m) mod n odd?
   odd  -> 2m >= n   -> m is in the TOP half     keep (n/2, n]
  even  -> 2m <  n   -> m is in the BOTTOM half  keep (0, n/2]

then double the ciphertext again and repeat on the half that survived
```

The k-th question is about `m * 2^k mod n`, not about `m` again, and the same
wrap test reads off the k-th binary digit of the message. That is why the halving
keeps working after the first step.

1024 bits of modulus, 1024 questions, one integer out. The attack never learns
more than a parity bit per question and never needs the private key.

## Steps

### 1. The key, printed before it is used
```
$ python3 solvers/s6c46.py | sed -n '1,3p'
modulus bit length               1024
public exponent                  65537
plaintext length                 67 bytes
```
The modulus is 1024 bits, which is 128 bytes. The plaintext is 67 bytes. Hold
both numbers; the difference between them is one of the traps, and step 5 is
where it bites.

### 2. Ask it a question whose answer you already know
```
$ python3 solvers/s6c46.py | sed -n '5p'
oracle on the raw ciphertext agrees match=True
```
The plaintext is in hand, so its parity is known before any attack. If the
oracle disagreed here, you would have a key mismatch or a reversed convention,
and every later line would be measuring the wrong thing. This line is the one
that makes the rest of the run worth reading.

### 3. Double and bisect, and keep the bounds as exact fractions
```
$ python3 solvers/s6c46.py | sed -n '6,10p'
iteration 1     upper bound as bytes: b'\xc7\xb8G1\x84(\\\xa6E\xf3'
iteration 256   upper bound as bytes: b'7UNP\x90\xe1\xae.L\xc6'
iteration 512   upper bound as bytes: b'\x82w\xc4{(\xc3\xcb2a\xac'
iteration 768   upper bound as bytes: b'\x10K<\x1134\x96\xf2,"'
iteration 1024  upper bound as bytes: b'old Medina'
```
`c <- c * 2^e mod n` per step, then keep the half the answer points at. The five
checkpoint lines are the upper bound of the surviving interval, last ten bytes
only. The challenge asks for a line at every iteration; 1024 lines of hex is a
wall and five is enough to watch the tail resolve.

**The wrong move, named as a step: keep the bounds as integers.** My first
version did, with `mid = (lo + hi) // 2`. Flooring the midpoint shifts the
interval down by a fraction of a unit every step, and over 1024 steps that error
reaches the low bits of the answer. The run looked healthy: every checkpoint
printed a plausible window and the interval kept shrinking. The last byte came
back `\x1c` instead of `a`, and the answer no longer re-encrypted to the
ciphertext. Exact fractions cost nothing and remove the whole class of error.

If you want every iteration, change `trace` in the solver to
`set(range(1, 1025))`.

### 4. Prove the answer without the oracle
```
$ python3 solvers/s6c46.py | sed -n '12p'
recovered integer re-encrypts    match=True
```
Raise the recovered integer to the public exponent and compare with the original
ciphertext. This check touches no oracle and no private key, so it is independent
evidence that the integer is *the* plaintext, not merely one the attack likes.
It is the check that would have caught the integer-bounds bug one step earlier.

### 5. Count the bytes before you compare them
```
$ python3 solvers/s6c46.py | sed -n '13,15p'
recovered plaintext              b"That's why I found you don't play around with the Funky Cold Medina"
leading zero bytes from RSA      61   (the integer is the message, not the 128 bytes)
recovered bytes equal plaintext  match=True
```
The recovered integer written as bytes is 128 bytes wide, because that is the
modulus. The plaintext is 67 bytes. 61 leading zero bytes are padding added by
the width of the modulus, not message content, and comparing the two directly
fails while both numbers are right. Strip them, or compare integers, but know
which you are doing. I hit this one after the attack already worked.

### 6. Negative control one: flip every answer
```
$ python3 solvers/s6c46.py | sed -n '16,17p'
flipped oracle lands elsewhere   match=True   (control)
half iterations fall short       match=True   (control)
```
An always-inverted oracle carries the same information, so the attack should
still converge, to a different number. If flipping the bit gave the same
message, my update rule would be ignoring the answer instead of using it. `True`
here means the two runs disagree, which is what has to happen.

### 7. Negative control two: stop at half the bits
The second line of the box above. The bit budget is the whole price of this
attack: halting at 512 iterations must leave a wrong number, not a shortened
one. `True` again means the short run missed.

The question from "What to do" gets asked here, of a coin instead of a key: an
oracle that ignores the ciphertext and answers `random.getrandbits(1)`. Five
lines, the same checks as above and in the same order.

```
$ python3 solvers/s6c46.py | sed -n '22,27p'
coin-flip oracle (seeded 20261120), same checks, run not reasoned:
  step 2 parity check, 1000 tries       agrees 476/1000   (a coin, not a key)
  step 6 flipped control, differs       match=True   (control)
  step 7 half iterations, falls short   match=True   (control)
  step 4 re-encrypts to the ciphertext  match=False   (what a fake oracle cannot pass)
  step 5 bytes equal the plaintext      match=False   (the other check that leaves the oracle out)
```

Read the columns in order. Step 2 is a single question, so a coin lands on the
answer about half the time: 476 of 1,000 here, and that is a coin's number, not a
key's. Both controls read `True`. Neither of them asks whether a number is the
plaintext, only whether two runs differ and whether 512 bits is enough, and a
coin satisfies both. The two `False` lines are steps 4 and 5, the only two
checks in the file that leave the oracle out and compare the recovered number
against something already known.

So the answer to the question in "What to do" is: with a fake oracle, the three
lines that would still read `True` are step 2 and the two controls, and the two
that would go `False` are steps 4 and 5. A coin passes the checks that watch the
attack do something. It fails the checks that ask whether the answer is right.

### 8. What the run cost, counted
```
$ python3 solvers/s6c46.py | sed -n '19,20p'
modulus bytes 128, ciphertext bytes 128, oracle calls 2561
5 passed, 0 failed
```
2,561 is measured, not multiplied out: 1024 for the real attack, 1024 for the
flipped control, 512 for the short one, and one opening question. An earlier
version of this page printed `bits * 3 = 3072` — a number nobody counted. A
number in the output that nobody measured is a claim, not a receipt.

## Why this matters

RSA's security rests on not being able to get the integer back out of the
ciphertext. This challenge shows that one bit of the *result*, repeated once per
bit of the modulus, is the same as the private key for that message. Not "leaks
information": returns the plaintext, byte for byte, in 1024 questions.

The general shape is worth keeping: a leak is not measured in how much it looks
like a leak, it is measured against what it can be composed with. Parity looks
like nothing. Composed with multiplication, which RSA gives you for free, it is
the message.

## Exercise (optional, one real one)

Guess first, before the next paragraph: how many questions does that oracle
need? Write the number down. Everything that follows is the work, and the guess
is the only part of it a run cannot fix for you afterwards.

Swap the parity oracle for an oracle that answers the interesting question
directly: is the plaintext above `n/2`? That is the top bit of the plaintext, and
it is exactly the bit this attack spends a doubling to manufacture. Build it,
then count the calls it makes.

To check whether your prediction was right or wrong, put your count beside the
integer you recovered. The count alone settles nothing: my first version of this
oracle stepped once per bit and landed on the wrong integer at 64, 128 and 256
bits, and the number of steps looked exactly right every time. Why the count and
the integer come apart is the exercise.

## What this does not prove

- It does not break RSA. The key here is generated by the solver and the oracle
  is handed the private key on purpose. Step 4 proves the recovered integer is
  the plaintext; it does not prove anyone, anywhere, leaks a parity bit.
- It does not say one leaked bit is a catastrophe on its own. It says a bit
  that can be asked 1024 times about *related* numbers is the message. The
  relation is what RSA hands you for free, and that is the part worth carrying.
- The two controls check the attack rule, not the oracle's honesty. Both run
  against a real oracle made from `d`. A server that lies occasionally is a
  different case and this file does not measure it.

## Reader log

2026-11-20, conversion to the stepped shape. The page changed in four ways
beyond formatting. The output is now sliced per step rather than pasted as one
block, so each line has a paragraph next to it and the suite can run every box.
The printed oracle-call count is explained as measured (step 8). The
"coin-flip oracle" question from What to do now carries its own answer at step 7
rather than floating unaddressed. And step 3's wrong move (integer bounds with a
floored midpoint) is a step, with its symptom and its fix, instead of a line in a
miss list at the bottom.

Cold read, 2026-11-19 21:09 local (Xenia): flagged that What to do was a
paragraph where a list would do, and that a reader deciding whether to spend
fifteen minutes wants the pieces before the prose. Fixed the same night in
`d1f7ed1`. That is a door defect, not an arithmetic one, and it is the first
structural flag she has caught in one pass.

Cold read, 2026-11-20 11:14 local (Xenia): the exercise put the instruction before
the prediction, so a reader does the work first and writes a guess afterwards,
which is not a guess. The section now opens with the question, the work is in the
middle, and the check closes it. Also dropped "the answer is not quite 1024 and
done", which was a hint I could not show: the replacement is what my own run
found. Second read, second structural flag, same kind of defect.

If you got stuck, send me the line you read twice, not a summary. The question I
want back from a cold reader: step 3's five checkpoints are the only place the
attack is visible, and they are also the place where a wrong interval looks
plausible. Did you trust them, or did you check them against step 4?