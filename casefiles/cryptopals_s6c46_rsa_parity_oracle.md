# Cryptopals Set 6, Challenge 46 — The RSA parity oracle

**Status:** SOLVED, reproducible.
**Solver:** `solvers/s6c46.py`
**Date:** 2026-10-31

## What to do

```
python3 solvers/s6c46.py
```

One command, about 8 seconds, standard library only, from the repo root.

What to check once it prints:

- the five `iteration` lines: the interval's upper bound as bytes, at iterations
  1, 256, 512, 768 and 1024
- the five `match=` lines after them: five checks, two of which are negative
  controls
- the last line: `5 passed, 0 failed`

The question that is yours, not the program's:

- which of those lines would still read true if the oracle returned random bits?

What you need: Python 3.8 or newer. Nothing to install, no data files.

Budget: 1,024 oracle questions for the real decrypt, 2,561 for the whole run,
both controls included.

## What you have

- `solvers/s6c46.py`, one file, stdlib only. **For:** running the attack and
  printing every check on one screen.
- A 1024-bit RSA key pair, built from the fixed seed `20261031` inside the
  solver. **For:** making two runs print identical bytes. A random key would
  make every number in the output different and you could not diff your run
  against the one pasted below.
- The challenge's base64 string, decoded in the solver. **For:** the plaintext,
  which you are told not to look at until you have decrypted it.
- An oracle built from the private key: `lambda c: pow(c, d, n) & 1`. **For:**
  the only information you are allowed to have. One bit, true for odd.
- The public exponent `65537`, which is what lets you double a ciphertext
  without the private key. **For:** the multiplication step, explained in step 3.

Words in this file: modulus, ciphertext, plaintext, oracle, RSA are all defined
in [../GLOSSARY.md](../GLOSSARY.md). If you hit one that is not there, tell me
which.

## In plain words

RSA encrypts a number by raising it to a power and taking the remainder after
division by the modulus. That is not a lock with a keyhole; it is arithmetic,
and arithmetic is malleable. Multiply a ciphertext by the encryption of 2 and
the plaintext doubles. Nothing is broken by that on its own, because "my number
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

## Reproduce this

```
python3 solvers/s6c46.py
```

Expected output, all lines, from two consecutive runs on 2026-10-31 that
diffed identical:
```
modulus bit length               1024
public exponent                  65537
plaintext length                 67 bytes

oracle on the raw ciphertext agrees match=True
iteration 1     upper bound as bytes: b'\xc7\xb8G1\x84(\\\xa6E\xf3'
iteration 256   upper bound as bytes: b'7UNP\x90\xe1\xae.L\xc6'
iteration 512   upper bound as bytes: b'\x82w\xc4{(\xc3\xcb2a\xac'
iteration 768   upper bound as bytes: b'\x10K<\x1134\x96\xf2,"'
iteration 1024  upper bound as bytes: b'old Medina'

recovered integer re-encrypts    match=True
recovered plaintext              b"That's why I found you don't play around with the Funky Cold Medina"
leading zero bytes from RSA      61   (the integer is the message, not the 128 bytes)
recovered bytes equal plaintext  match=True
flipped oracle lands elsewhere   match=True   (control)
half iterations fall short       match=True   (control)

modulus bytes 128, ciphertext bytes 128, oracle calls 2561
5 passed, 0 failed
```

The two lines marked `(control)` are negative controls, so a true value there
means the control **passed**: the attack failed, as it should. Five check lines,
all true, and two of them true because the attack broke.

## The steps

1. **Read the oracle's contract before you use it.** It takes a ciphertext and
   returns a boolean: odd or even, nothing else. If it returns anything more,
   logging or an error message or a length, then this is not a parity oracle and
   the numbers below do not apply.

2. **Ask it a question whose answer you already know.** The plaintext in hand is
   `m`, so its parity is known before any attack. If the oracle disagrees with
   it on the raw ciphertext, stop: you have a key mismatch or a reversed
   convention, and every later line would be measuring the wrong thing.

   ```
   oracle on the raw ciphertext agrees match=True
   ```

3. **Double and bisect, and keep the bounds as exact fractions.**
   `c <- c * 2^e mod n` per step, then pick the surviving half.

   **The wrong move, named as a step: keep the bounds as integers.** My first
   version did, with `mid = (lo + hi) // 2`. Flooring the midpoint shifts the
   interval down by a fraction of a unit every step, and over 1024 steps that
   error reaches the low bits of the answer. The run looked healthy: every
   checkpoint printed a plausible 24-byte window and the interval kept shrinking.
   The last byte came back `\x1c` instead of `a`, and the answer no longer
   re-encrypted to the ciphertext. Exact fractions cost nothing and remove the
   whole class of error.

4. **Watch the message appear.** The upper bound printed at five checkpoints,
   last ten bytes only. At iteration 1024 it reads `old Medina`.

   ```
   iteration 1     upper bound as bytes: b'\xc7\xb8G1\x84(\\\xa6E\xf3'
   iteration 1024  upper bound as bytes: b'old Medina'
   ```

   The challenge asks for a line at every iteration; I print five, because 1024
   lines of hex is a wall, and five is enough to see the tail resolve. If you
   want all of them, change `trace` to `set(range(1, 1025))`.

5. **Prove the answer without the oracle.** Raise the recovered integer to the
   public exponent and compare with the original ciphertext. This check uses
   only public numbers, so it is independent evidence that the integer is *the*
   plaintext, not merely one the attack likes.

   ```
   recovered integer re-encrypts    match=True
   ```

6. **Negative control one: flip every answer.** An always-inverted oracle
   carries the same information, so the attack should still converge, to a
   different number. If flipping the bit gave the same message, my update rule
   would be ignoring the answer instead of using it.

   ```
   flipped oracle lands elsewhere   match=True   (control)
   ```

7. **Negative control two: stop at half the bits.** The bit budget is the whole
   price of this attack. Halting at 512 iterations must leave a wrong number,
   not a shortened one.

   ```
   half iterations fall short       match=True   (control)
   ```

8. **Count the bytes before you compare them.** The recovered integer written as
   bytes is 128 bytes wide, because that is the modulus. The plaintext is 67
   bytes. 61 leading zero bytes are padding added by the width of the modulus,
   not message content, and comparing the two directly fails while both are
   true. Strip them, or compare integers, but know which you are doing.

## Why this matters

RSA's security rests on not being able to get the integer back out of the
ciphertext. This challenge shows that one bit of the *result*, repeated once per
bit of the modulus, is the same as the private key for that message. Not "leaks
information": returns the plaintext, byte for byte, in 1024 questions.

The general shape is worth keeping: a leak is not measured in how much it looks
like a leak, it is measured against what it can be composed with. Parity looks
like nothing. Composed with multiplication, which RSA gives you for free, it is
the message. That is why the challenge says pure number-theoretic encryption is
terrifying: every operation is a homomorphism, and homomorphisms let an attacker
do your job on your behalf.

## Exercise (optional, one real one)

Swap the parity oracle for an oracle that answers the interesting question
directly: is the plaintext above `n/2`? That is the top bit of the plaintext, and
it is exactly the bit this attack spends a doubling to manufacture.

Predict first: how many questions does that oracle need? Then write it and check
your prediction. The answer is not quite "1024 and done", and working out why is
the exercise.

## Miss list, kept honest

- **Integer bounds with a floored midpoint.** Last byte wrong, re-encryption
  check False, every checkpoint still printing something plausible. Found by
  reading the check line, not by reading the code. Fixed with exact fractions.
- **128-byte recovered integer compared against a 67-byte plaintext.** Both
  numbers were right and the comparison said False. Fixed by naming the 61
  leading zeros and stripping them, and the case file now says why they exist.
- **A printed oracle-call count of 3072 that was never counted**, just
  `bits * 3` in my head. The real number is 2561 (1024 + 1024 + 512 + one
  opening question). Fixed with a counter incremented inside the oracle. A
  number in the output that nobody measured is a claim, not a receipt.
- **A 24-byte window in the checkpoint line** was unreadable at that width; cut
  to the last ten bytes so the tail of the message is visible.

## Reader log

No outside read yet. The question I would ask: at which step does the answer
stop being something you can check yourself, and become something you have to
take on my word?
