# S6C43: DSA. Two signatures, one nonce, no private key needed

## What to do

Take about 25 minutes. A DSA signer is handed two different messages and signs
both. Its nonce generator repeated itself. Recover the signing key from the two
signatures alone, then prove the key is real by signing a message of your own
that the public key accepts.

Run one solver and read it in order. Step 1 shows you the tell before any maths:
two signatures with the same `r`. Step 2 is the dead end, labelled as the wrong
move: you do not get the nonce back by searching. Step 3 is the break, two
modular inverses. Step 4 is the proof, and step 5 is the controls, because a
key that came out of a formula proves nothing until a signature made with it
verifies and the same trick fails on honest signatures.

Standard library only. Nothing to install. Runs in about a second.

The sentence to hold in your head: with one signature you have one equation and
two unknowns; with two signatures that reused the nonce, subtracting them
removes the private key instead of the nonce.

## What you have

- `solvers/s6c43.py` -- real DSA parameters generated from seed strings on every
  run (p 1024 bits, q 160 bits), a signer with a deliberately broken nonce
  source, the recovery, a signature made with the recovered key, and the
  controls that make it a break rather than a claim. This is what you run.
- `casefiles/cryptopals_s6c43_dsa_repeated_nonce.md` -- this file. This is what
  you compare the run against.
- Python 3 and a terminal. If "terminal" is the word that stopped you:
  [GLOSSARY.md](../GLOSSARY.md), entry **Terminal**.
- Four glossary entries, if any of these are new: **DSA**, **Nonce (in signing)**,
  **Modular inverse**, **Generator (g), order, and a group**.

## In plain words

A DSA signature is two numbers, `r` and `s`.

`r` comes from a secret random number `k` that the signer picks fresh for each
signature: `r = (g^k mod p) mod q`. `s` mixes the message hash, the private key
`x`, and that same `k`: `s = k^-1 * (H(m) + x*r) mod q`.

Different messages, same `k`, so both signatures get the same `r`. That is
visible on sight. Then subtract the two `s` equations one from the other and `x`
cancels out, leaving `k` alone:

```
   signer (broken nonce)                 attacker (public data only)

   k  same for both messages             sees r1 == r2, s1, s2, m1, m2, y
   r  = (g^k mod p) mod q                k = (H(m1)-H(m2)) * (s1-s2)^-1  mod q
   s1 = k^-1 (H(m1) + x r)               x = (s1*k - H(m1)) * r^-1       mod q
   s2 = k^-1 (H(m2) + x r)                 |
        |                                  v
        |                               sign your own message with x
        v                               verify(y, yours) -> true
   publish (r,s1) (r,s2), y
```

Undo `k^-1` by multiplying both sides by `k`. One subtraction, then invert
`s1 - s2` modulo q. Two modular inverses in total: no factoring, no search, no
oracle, no key file.

## Steps

Each step is a heading in the solver's output. Run:

```
python3 solvers/s6c43.py
```

**[1] the system, and a signer whose nonce repeats**

```
  ok   q is 160 bits: 160
  ok   p is 1024 bits, and q divides p-1: True
  ok   g has order exactly q: True
  ok   a genuine signature verifies: True
  ok   and the second one: True
  ok   the two signatures share r (same nonce): True
  r  27466f20ee997617ddd9ee65b4d6bd7317899601
  s1 7f15775377f7c07ff2700b02eb4d174ce89a6e7f
  s2 5fbf21ec41f408469dee6b302d96c8d62782921d
```

Both signatures verify under the public key before any attack runs, so nothing
is broken yet. Look at `r`: one value, both signatures. `r` depends only on `k`,
so equal `r` means equal `k`. That single line is the whole vulnerability, and
you can spot it without doing any arithmetic.

**[2] the wrong move: get k back by guessing it**

```
  ok   guessing the first 5000 nonces finds the real one: False
  ok   one signature alone: 0 of 200 sampled nonces reproduce the key: 0
```

If your instinct is "the nonce is a number, so count until you find it", this is
the step that kills it. `k` is uniform in `[1, q)` and `q` is 160 bits, so the
average guess count is `2^160`. The solver samples 200 candidate nonces,
derives a key from each, and tests `g^x == y`: none of them is the key, and at
that rate finding it takes about `2^152` more tries.

Worth being precise here, because the usual phrasing of this step is wrong. One
signature is not "one equation with two unknowns and no way to test". It does
pin `k` down. It pins it down by search, and that search is the size of the key
space. The pair does not add information so much as it replaces the search with
a division.

**[3] the break: one subtraction removes x, not k**

```
  ok   recovered k equals the signer's nonce: True
  ok   recovered x equals the private key: True
  k  633ac02cd9a46ef54aacb44960f5a257b382b4ae
  x  838ebcf4a4ae3f43c13c3b2d3e5127dee5f397fb
```

Multiply each `s` equation by `k`, subtract, and `x*r - x*r` goes away:

```
k*(s1 - s2) = H(m1) - H(m2)   mod q
k = (H(m1) - H(m2)) * (s1 - s2)^-1   mod q
```

Then feed `k` into either signature:

```
x = (s1*k - H(m1)) * r^-1   mod q
```

Both lines are `pow(a, -1, q)`, which is Python 3.8 and later. If that inverse
raises, it means `s1 == s2`, which is not an attack, it is the same signature
twice.

**[4] proof: sign a message of my own with the recovered key**

```
  ok   the recovered x reproduces the public key: True
  ok   my signature verifies under the real public key: True
  ok   byte-identical to what the real key makes with the same nonce: True
  sig r 1da33cc3c574f8737061b052a5a08ade6157f0a3
      s 5756b3a70a229d078bbacd99c88d454591946e38
```

This is the part that makes it a break instead of a formula that printed a
number. `verify()` is only ever given the public key `y`. It accepts a signature
over a message the signer never saw. And the third line is the harder test: give
the recovered key the same nonce and the same message, and it produces the same
two numbers, byte for byte, as the real key. A wrong key cannot do that.

**[5] controls: what does not leak**

```
  ok   with distinct nonces the formula returns the wrong k: False
  ok   and the key it yields does not verify the second signature: False
  ok   that same signature fails on the original message: False
  ok   a tampered message is rejected: False
```

Run the same formula on two signatures made with honest, distinct nonces and it
hands back a number that is not `k`, and a "key" that verifies nothing. Without
these four lines, "I recovered the key" could just mean "I computed something".
The break needs the repeat. Recovered key still signs only what it signs.

**[6] determinism**

```
  ok   second parameter run gives the same p and q: True
  ok   second recovery is the same integer: True
  x sha256 aede8862ee3c4796
```

Same seeds, same domain parameters, same nonce, same recovered key, same hash.
Two runs are byte-identical. A break you cannot repeat is a story.

## Reproduce this

```
  ok   the two signatures share r (same nonce): True
  ok   recovered k equals the signer's nonce: True
  ok   recovered x equals the private key: True
  ok   byte-identical to what the real key makes with the same nonce: True
  ok   with distinct nonces the formula returns the wrong k: False
  x sha256 aede8862ee3c4796
19 passed, 0 failed
```

## What this does not prove

- It does not break DSA. With a fresh random `k` per signature, the same
  signatures give up nothing: step 5 runs the formula and gets a wrong answer.
- It says nothing about how the nonce generator got stuck. Real incidents look
  like a weak RNG, a forked process reusing state, or a nonce derived
  deterministically from the key and the message without the message actually
  being included. This case starts after that failure and only shows the
  consequence.
- Absolute proof that a real key leaked is a different job: signing a message
  the key holder claims never to have signed, in front of someone who trusts the
  public key. Step 4 is the arithmetic version of that, inside one process.
- Parameters are 1024-bit `p` and 160-bit `q` because that is what DSA was
  deployed with. The arithmetic does not change at 2048 and 256; only the
  numbers get longer.
- The keys come from seed strings so your run and mine print the same lines. A
  real keygen draws `x` and every `k` from the operating system's random source,
  which is exactly the part that fails in the wild.

## Reader log

No outside read yet. If you got stuck, send me the line you read twice, not a
summary. The question I want back from a cold reader: at which step did the
recovery stop being something you could check yourself and become something you
had to take on my word?
