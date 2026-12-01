# S6C41: a server that signs any integer, and a letter you never opened

## What to do

- A server holds an RSA private key and applies it to any integer handed to it,
  with no padding and no checks. You hold a ciphertext. Your job is the
  message, byte for byte, without the private key.
- Job: the plaintext. Not "a signature", not "a key", not "a session" - the
  letter.
- `python3` 3.8 or newer, standard library only: no packages, no build step, no
  network. Every command runs from the repo root.
- Step 3 is the wrong move, labelled as one on purpose: the previous case's
  cube root does not carry over, because `c` was wrapped by `n` before you saw
  it. The step counts what it found instead: a 65537th root of `1`, which is
  the only integer under `n` that has one.
- Step 4 is the break, and it is one request: hand the server `c`, get `m`
  back. Step 5 walks that same arithmetic on a key small enough to check with
  pen and paper.
- Step 7 is the repair, and it opens with a count rather than a promise. Of
  65,536 uniform blocks, 2 start `00 02` and 1 of those gets signed; force
  4,096 blocks to start `00 02` and 1,509 pass, 36.8%. So the door is one
  signable block in 177,890, not one in 65,536. A block that decodes to a hash
  still gets signed, and what comes back is a digest, not the message.
- If you read one line of the run, read
  `plaintext  the letter arrived already opened and the reader signed it anyway. he kept the envelope.`,
  then step 5 for why a single answered request is enough. The digest
  `10e496721b9117ca` is the check that the bytes are the bytes.

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are machine output.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

## What you have

- `solvers/s6c41.py`: one pinned key rebuilt from a seed string on every run,
  a signing oracle with no checks, an 88-byte message, a small-number walk of
  the same arithmetic, and a count of what a shape check lets through. This is
  what you run, and every number it claims it prints.
- `casefiles/cryptopals_s6c41_rsa_recover_oracle.md`: this file. This is what
  you compare the run against.
- `GLOSSARY.md`, entries **Terminal**, **RSA**, **Modulus**, **Malleability**.
  This is where to go if one of those words is the thing that stopped you.

## In plain words

RSA has two operations that look different and are not: encrypting with the
public half, and signing with the private half. Both are "raise this number to
a power, keep the remainder". The public half wraps a number; the private half
unwraps it.

So if a server is willing to apply the private half to any number you name, it
is willing to unwrap anything. You do not need to break the key. You need to
hand the server the thing you want unwrapped and call it a signature request.

```
   server                                     attacker
   holds d, never shares it                   holds n, e, c

   sign(x) = x^d mod n                        c = m^e mod n
        ^                                          |
        |                                          |
        |   "please sign this, it's an integer"    |
        |   <--------------------------------------+
        |
        +-->  sign(c) = (m^e)^d = m^(ed) = m

   The value that came back is the message. Not a signature of it.
   Nothing was factored, no key was stolen, one request was answered.
```

## Steps

### 1. Two machines, one key

```
$ python3 solvers/s6c41.py | sed -n '/^\[1\]/,/^\[2\]/{/^\[2\]/!p}'
[1] two machines, one key
  ok   n is 1023 or 1024 bits: True
  ok   e*d = 1 mod lambda: 1
  ok   an honest signature verifies: True
  ok   an honest signature is not the message: False
  n 1023 bits  e 65537  block 128 bytes
  The service: 'give me an integer, I will apply d to it.'
  No padding check, no length limit, no list of allowed messages.
```

Every line under a heading comes from the command above it. Copy a command,
run it in the repo root, and you should see the same lines.

Two of the four checks in this step must stay true all the way to the end: the
key works for honest signatures, and an honest signature is not the message.
Nothing in the key is broken here, before or after.

The service's rule is the paragraph at the bottom: give me an integer, I will
apply d to it. No padding check, no length limit, no list of messages I am
willing to sign. That sentence is the vulnerability, and everything after this
step is arithmetic you already know.

### 2. What the attacker holds

```
$ python3 solvers/s6c41.py | sed -n '/^\[2\]/,/^\[3\]/{/^\[3\]/!p}'
[2] what the attacker holds
  ok   message fits in one block: True
  ok   ciphertext is not the message: True
  ok   ciphertext does not verify as a signature of the message: False
  message 88 bytes  c 1023 bits
  Stock on hand: n, e, c. Not d. Not p. Not q. Not the message.
```

`c` is a 1023-bit number that looks like noise. It does not verify as a
signature of anything, and it is not the message. The attacker has `n`, `e` and
`c`, and none of `d`, `p`, `q`, or the message.

### 3. The wrong move: reuse the last rung

```
$ python3 solvers/s6c41.py | sed -n '/^\[3\]/,/^\[4\]/{/^\[4\]/!p}'
[3] the wrong move: reuse the last rung
  ok   c is an exact 65537th power: False
  ok   integer 65537th root of c recovers the message: False
  a 1024-bit number has a 65537th root only if it is 1; root found 1
  This is the S5C40 instinct, and it is right to check it: that attack
  rooted m^3 because m^3 had never been wrapped. Here c = m^e mod n.
  The wrap is a multiple of n and the root of the wrapped number is junk.
```

If you came here from S5C40 (broadcast, e = 3), your first instinct is an
integer root. Check it and move on: it is wrong here, and the reason matters.
That attack rooted `m^3` because `m^3` had never been wrapped. Here the number
you hold is `m^e mod n`, so the thing you would be rooting is `m^e` minus some
multiple of `n`, and the root lands on 1.

This is the dead end. Have the oracle or stop.

### 4. The break: hand the ciphertext to the oracle

```
$ python3 solvers/s6c41.py | sed -n '/^\[4\]/,/^\[5\]/{/^\[5\]/!p}'
[4] the break: hand the ciphertext to the oracle
  ok   oracle signed it without asking what it was: True
  ok   what came back is smaller than n: True
  ok   the 'signature' equals the plaintext integer: True
  ok   byte-exact plaintext: True
  plaintext  the letter arrived already opened and the reader signed it anyway. he kept the envelope.
  sha256     10e496721b9117ca
  One call. The attacker never used d; the server did, on the attacker's
  behalf. The message was never signed, it was unwrapped.
```

That is the break. One request, one reply, and the reply decodes to English.
The attacker never touched `d`; the server applied `d` on the attacker's
behalf, and the server cannot tell this from a signature request, because at
this layer those are the same request.

### 5. Why, walked on small numbers

```
$ python3 solvers/s6c41.py | sed -n '/^\[5\]/,/^\[6\]/{/^\[6\]/!p}'
[5] why, walked on small numbers
  p 61 q 53 n 3233 e 17 d 413 lambda 780
  message m 65  ->  c = m^e mod n = 65^17 mod 3233 = 2790
  oracle: c^d mod n = 2790^413 mod 3233 = 65
  ok   toy: the oracle's answer is the message: True
  hand it m instead: m^d mod n = 65^413 mod 3233 = 588
  ok   toy: signing the message itself does not return it: False
  So the input matters, and only one input unwraps: give it c and you
  get m back. Here is why the same operation does that.
  c^d = (m^e)^d = m^(e*d) = m^(1 + k*lambda)
  = m * (m^lambda)^k = m, because m < n and every m^lambda is 1 mod n.
  A ciphertext and a message are the same kind of object to this key:
  two integers under n. So 'unwrap' and 'sign' are the same operation.
```

The line to notice is the second oracle line: handing over the **message**
gives you 588, which is noise. Handing over the **ciphertext** gives you 65, the
message. Same operation, same key, and only one of the two inputs unwraps. This
is not "the oracle gives back whatever you fed it".

The algebra, on those numbers:

```
c^d = (m^e)^d
    = m^(e*d)
    = m^(1 + k*lambda)      because e*d = 1 mod lambda
    = m * (m^lambda)^k
    = m                     because m < n, and m^lambda = 1 mod n
```

`lambda` here is `lcm(p-1, q-1)`, and it has one property you need: raise any
number coprime to `n` to it and you land on 1 mod `n`. So `(m^lambda)^k` drops
out. The last step needs `m < n`, true of any message that fits in one block.

### 6. This one does not need a small e

```
$ python3 solvers/s6c41.py | sed -n '/^\[6\]/,/^\[7\]/{/^\[7\]/!p}'
[6] this one does not need a small e
  ok   the e = 3 key is a different modulus: True
  ok   e = 3: the same one call recovers the message: True
  ok   e = 3: byte-exact: True
  S5C40 needed e = 3 AND three recipients. This needs neither, and
  e = 65537 works exactly as well. That is how you tell the two breaks
  apart: one is arithmetic you can get lucky with, one is a service.
```

This is how you tell the two breaks apart. The broadcast attack needed a
small `e` and three recipients. This one needs one key, and `e = 65537` works
exactly as well as `e = 3`. There is no number to tune. The defect is the
service, not the parameters.

### 7. The repair, measured before it is believed

```
$ python3 solvers/s6c41.py | sed -n '/^\[7\]/,/^\[8\]/{/^\[8\]/!p}'
[7] control: the same key, behind the check that ends it
  ok   strict signer accepts a v1.5 block: True
  ok   strict signer verifies against the decoded block: True
  ok   strict signer refuses the ciphertext: True
  refusal reason: block is not 00 02 ...
  A padded ciphertext does not start with 00 02, so the request never
  reaches d. The oracle still exists; it just answers a narrower
  question, and the narrow question is not the one worth asking.
  ok   512 raw integers refused with d replaced by None (d never touched): 0
  65536 uniform blocks: 2 start with 00 02, 1 of those signed
    no 00 separator: 1
    signed: 1
  ok   the shape test is a filter, not a message check: True
  4096 blocks forced to start 00 02: 1509 signed = 36.8% (+- 0.8% at one sigma)
  door width = 0.368 x 2^-16 = 1 signable block in 177,890
  ok   the uniform sample counted the prefix, not the door: True
  ok   a hash-signature also survives the fix: True
  ok   its plaintext is a digest struct, not the message: True
  So the rule that closes it is not 'sign nothing'. It is: sign only
  what decodes as a structure you built, and never sign a bare integer.
```

Read the last four lines of this step before the prose above them, because
they are the ones that used to be argued and are now counted.

`d replaced by None` makes the order of the checks executable. With `d` swapped
for `None`, any call that reached `pow()` would raise. The run finishes, so all
512 refusals stopped before the key. That is "it is refused before `d` is
touched" turned into something a machine prints.

Then there are two measurements of the door, and they are different questions.
Of 65,536 uniform 128-byte blocks, 2 start with `00 02`, and one of those is
signed. That is the **joint** rate: it mixes "how often a random block starts
with the prefix" (about 2^-16) with "how often a prefixed block survives the
rest of the shape". Two blocks cannot tell a door one percent wide from one
ninety-nine percent wide, and the first version of this page read the joint as
if it were the door.

So the second line samples the second question on its own. Force 4,096 blocks to
start `00 02` and count the passes: **1,509 signed, 36.8%**. Multiply by the
prefix rate and the door is about `0.368 x 2^-16`, one signable uniform block in
**177,890**, not one in 65,536. The `+- 0.8%` is the binomial spread at that
sample size, printed so the percentage is not read as exact. The check beside it
is the plain version of the same point: the conditioned sample found far more
signable blocks than the uniform one, so the uniform count was a count of
prefixes, not of the door.

What that means in one line: a block that looks like a padding structure gets
signed whatever is inside it. The filter is real, it is narrower than the
two-byte prefix because of the separator and the minimum padding length, and it
is nowhere near narrow enough to be a message check.

That is the half people get wrong. Blocking this ciphertext is real and it
works: the request never reaches `d`. It is not the fix on its own, because
"sign anything shaped like this" is still a signing service for whoever can
shape a block. What closes it is the rest of this step: sign a digest you
built, in the structure you built, so the answer that comes back is 32 bytes of
hash in a wrapper and never a message.

### 8. Determinism

```
$ python3 solvers/s6c41.py | sed -n '/^\[8\]/,$p'
[8] determinism
  ok   second keygen gives the same n: True
  ok   second run's answer is the same integer: True
  ok   second run's plaintext matches: True
  Same seeds, same key, same bytes. A break you cannot repeat is a
  story, not a break.

29 passed, 0 failed
```

Same seeds, same key, same bytes. The tally on the last line is the solver's
own count, not a number typed here.

### 9. Same bytes twice, shown by diff

```
$ python3 solvers/s6c41.py > a.txt && python3 solvers/s6c41.py > b.txt && diff a.txt b.txt && echo identical
identical
```

Two runs, diffed. Empty output from `diff` plus the word it prints means the
bytes are identical, and that is a claim about your machine and mine at once.

## What this does not prove

- It does not break RSA. Every check on the key itself stays green through the
  whole run. What is broken is a service that will apply `d` to an integer it
  did not build.
- It does not prove that a PKCS#1 v1.5 shape check is a fix on its own. Step 7
  counts it: 1 in 65,536 uniform blocks is signed. Shape narrows the door, and
  a signer still hands a private-key operation to anybody who can shape a
  block. The fix is the last two lines of step 7: sign a digest you built,
  never a bare integer.
- It says nothing about a server that signs only a fixed list of messages, or
  only after authenticating the caller. Those are the same fix in different
  clothes: narrow the input.
- The keys are derived from seed strings so your run and mine print the same
  numbers. A real keygen draws its primes from the operating system's random
  source.
- The oracle here is a function call in one process, not a network service.
  Nothing about the break depends on that, and nothing in this file exercises
  the network part.

## Exercise

Take the 65,536-block sweep in step 7 and make it print the block it signed.
Then say what a verifier would additionally have to know before it accepted
that block as a signature of somebody's message. Step 7 prints the refusals;
the accepted block is yours to find, and the answer is in the structure, not in
the key.

## Reader log

**No outside read yet.** Converted to this shape and run by the control on
2026-11-18; that is evidence the page is followable, not evidence anyone
followed it. If you get stuck, send the line you read twice rather than a
summary: that line is worth more to me than a compliment.
