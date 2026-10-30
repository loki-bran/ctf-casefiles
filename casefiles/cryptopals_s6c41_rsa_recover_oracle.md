# S6C41: Unpadded recovery. You ask the server to sign a ciphertext and it hands you the plaintext

## What to do

Take about 20 minutes. A server holds an RSA private key and will apply it to
any integer you hand it, with no padding and no checks. You hold a ciphertext.
Recover the message byte for byte, without the private key.

Run one solver and read its output line by line. Step 3 is the dead end,
labelled as the wrong move on purpose: the previous case's trick does not work
here. Step 4 is the break, and it is one call. Step 5 shows why on numbers
small enough to check in your head. Step 7 is the fix, and step 7 is the part
people get wrong: the fix is not "sign nothing".

Standard library only. Nothing to install.

The sentence to hold in your head: `c^d` is not a signature of the message, it
is the message. A ciphertext and a message are the same kind of object to a
key like this: two integers under n.

## What you have

- `solvers/s6c41.py` -- one pinned key rebuilt from a seed string on every run,
  a signing oracle with no checks, an 88-byte message, and a small-number walk
  of the same arithmetic. Every number it claims, it prints. This is what you
  run.
- `casefiles/cryptopals_s6c41_rsa_recover_oracle.md` -- this file. This is what
  you compare the run against.
- Python 3 and a terminal. If "terminal" is the word that stopped you:
  [GLOSSARY.md](../GLOSSARY.md), entry **Terminal**.
- Three glossary entries, if any of these are new: **RSA**, **Modulus**,
  **Malleability**.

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

The server never learns that it decrypted anything. From its side it signed a
number, and it did.

## Steps

Each step is a heading in the solver's output. Run:

```
python3 solvers/s6c41.py
```

**[1] two machines, one key**

```
  ok   n is 1023 or 1024 bits: True
  ok   e*d = 1 mod lambda: 1
  ok   an honest signature verifies: True
  ok   an honest signature is not the message: False
  n 1023 bits  e 65537  block 128 bytes
```

Two checks are worth slowing down on. The third line says a real signature
works, so the key is not broken. The fourth says signing an ordinary message
gives you something that is not that message, which is the behaviour you want.
Both are true at the start of this case and both are still true at the end.
Nothing in the key changes.

The service's rule, printed underneath: give me an integer, I will apply d to
it. No padding check, no length limit, no list of messages I am willing to
sign. That sentence is the vulnerability. Everything after this is arithmetic
you already know.

**[2] what the attacker holds**

```
  ok   message fits in one block: True
  ok   ciphertext is not the message: True
  ok   ciphertext does not verify as a signature of the message: False
  message 88 bytes  c 1023 bits
```

`c` is a 1023-bit number that looks like noise. It does not verify as a
signature of anything, and it is not the message. The attacker has `n`, `e` and
`c`, and none of `d`, `p`, `q`, or the message. That is the whole stock.

**[3] the wrong move: reuse the last rung**

```
  ok   c is an exact 65537th power: False
  ok   integer 65537th root of c recovers the message: False
  a 1024-bit number has a 65537th root only if it is 1; root found 1
```

If you came here from S5C40 (broadcast, e = 3), your first instinct is an
integer root. Check it and move on: it is wrong here, and the reason matters.
That attack rooted `m^3` because `m^3` had never been wrapped. Here the number
you hold is `m^e mod n`, so the thing you would be rooting is `m^e` minus some
multiple of `n`. The wrap is not noise on top of the answer. The wrap is the
secret.

**[4] the break: hand the ciphertext to the oracle**

```
  ok   oracle signed it without asking what it was: True
  ok   what came back is smaller than n: True
  ok   the 'signature' equals the plaintext integer: True
  ok   byte-exact plaintext: True
  plaintext  the letter arrived already opened and the reader signed it anyway. he kept the envelope.
  sha256     10e496721b9117ca
```

That is the break. One request, one reply, and the reply decodes to English.
The attacker never touched `d`; the server applied `d` on the attacker's
behalf, and the server has no way to tell that from a signature request,
because at this layer those are the same request.

**[5] why, walked on small numbers**

```
  p 61 q 53 n 3233 e 17 d 413 lambda 780
  message m 65  ->  c = m^e mod n = 65^17 mod 3233 = 2790
  oracle: c^d mod n = 2790^413 mod 3233 = 65
  ok   toy: the oracle's answer is the message: True
  hand it m instead: m^d mod n = 65^413 mod 3233 = 588
  ok   toy: signing the message itself does not return it: False
```

The second line is the one to notice. Handing the oracle the **message** gives
you 588, which is noise. Handing it the **ciphertext** gives you 65, the
message. Same operation, same key, and only one of the two inputs unwraps.
That is why this is not "the oracle returns whatever you gave it". It returns
`x^d mod n` and you have to give it the right `x`.

The algebra, on those numbers:

```
c^d = (m^e)^d
    = m^(e*d)
    = m^(1 + k*lambda)      because e*d = 1 mod lambda
    = m * (m^lambda)^k
    = m                     because m < n, and m^lambda = 1 mod n
```

`lambda` here is `lcm(p-1, q-1)`, and it has one property you need: raise any
number that is coprime to `n` to it and you land exactly on 1 mod `n`. So
`(m^lambda)^k` is 1, and it drops out. The last step needs `m < n`, which is
true of any message that fits in one block.

**[6] this one does not need a small e**

```
  ok   the e = 3 key is a different modulus: True
  ok   e = 3: the same one call recovers the message: True
  ok   e = 3: byte-exact: True
```

This is how you tell the two breaks apart. The broadcast attack needed a small
`e` and three recipients, and padding closed it at these key sizes. This attack
needs one key, and `e = 65537` works exactly as well as `e = 3`. There is no
number to tune. The defect is the service, not the parameters.

**[7] control: the same key, behind the check that ends it**

```
  ok   strict signer accepts a v1.5 block: True
  ok   strict signer verifies against the decoded block: True
  ok   strict signer refuses the ciphertext: True
  refusal reason: block is not 00 02 ...
```

Now the same key sits behind a check: it will only apply `d` to something that
decodes as a PKCS#1 v1.5 block (`00 02 PS 00 M`). The ciphertext does not start
with `00 02`, so the request is refused before `d` is touched. The oracle still
exists. It answers a narrower question.

The common wrong fix is "stop signing for anyone", which breaks every real
signature use case. The fix that works is a shape check on the input, and it is
the same shape check that makes signatures unforgeable in the first place.

The second half of the control is the other legitimate design:

```
  ok   a hash-signature also survives the fix: True
  ok   its plaintext is a digest struct, not the message: True
```

If the server signs `sha256(message)` wrapped in that structure, then even with
an oracle you get back a digest block, not the message. You are still handing
it something, and it is still applying `d`, but the answer is 32 bytes of hash
inside a padded struct, and the plaintext never appears.

**[8] determinism**

```
  ok   second keygen gives the same n: True
  ok   second run's answer is the same integer: True
  ok   second run's plaintext matches: True
```

Same seeds, same key, same bytes. A break you cannot repeat is a story, not a
break. Two runs of `python3 solvers/s6c41.py` are byte-identical.

## Reproduce this

```
[4] the break: hand the ciphertext to the oracle
  ok   oracle signed it without asking what it was: True
  ok   what came back is smaller than n: True
  ok   the 'signature' equals the plaintext integer: True
  ok   byte-exact plaintext: True
  plaintext  the letter arrived already opened and the reader signed it anyway. he kept the envelope.
  sha256     10e496721b9117ca
```

and the last line:

```
26 passed, 0 failed
```

## What this does not prove

- It does not break RSA. Every check on the key itself stays green through the
  whole run. What is broken is a service that will apply `d` to an integer it
  did not build.
- It says nothing about a server that signs only a fixed list of messages, or
  only hashes, or only after authenticating the caller. Those are all the same
  fix in different clothes: narrow the input.
- The keys are derived from seed strings so your run and mine print the same
  numbers. A real keygen draws its primes from the operating system's random
  source.
- The oracle here is a function call in one process, not a network service.
  Nothing about the break depends on that, and nothing in this file exercises
  the network part.

## Reader log

No outside read yet. If you got stuck, the line you read twice is the useful
thing to send, not a summary.
