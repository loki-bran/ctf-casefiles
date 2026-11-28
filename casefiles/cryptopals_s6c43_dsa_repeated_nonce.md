# S6C43: DSA. Two signatures from one signer, no private key

## What to do

A DSA signer is handed two different messages and signs both. The nonce it
picks is the same one twice.

- Take about twenty-five minutes. Step 2 is the wrong move, 3 is the break, 4
  is the proof, 5 is the controls.
- Job: recover the signing key from the two signatures and the public key
  alone, then sign a message of your own that that public key accepts.
- Step 2 is the instinct labelled as one: guess the nonce and search. It runs
  on a deliberately small group so you can watch the search finish, then the
  same arithmetic prints what it costs at the real size.
- Step 5 is what keeps step 3 honest: the same formula run on signatures that
  did not reuse a nonce has to fail, or "recovered the key" means nothing.
- Python 3.8 or newer, standard library only. Nothing to install, no build
  step, no network. Run every command from the repo root.

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are the machine's output.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

Hold this one sentence: **one signature is one equation and two unknowns**, so
it pins the nonce by search, not by algebra; two signatures that reused the
nonce lose the private key to a subtraction, and the search becomes a division.

## What you have

- `solvers/s6c43.py`: real DSA parameters rebuilt from seed strings on every
  run (p 1024 bits, q 160 bits), a signer with a deliberately broken nonce
  source, a small q 20-bit group where the nonce search actually finishes, the
  recovery, a signature made with the recovered key, and the controls. Every
  number it claims, it prints. This is what you run.
- `casefiles/cryptopals_s6c43_dsa_repeated_nonce.md`: this file. This is what
  you compare the run against.
- `GLOSSARY.md`, entries **Terminal**, **DSA**, **Nonce (in signing)**,
  **Modular inverse**, **Generator (g), order, and a group**. This is where to
  go if one of those words is the thing that stopped you.

## In plain words

A DSA signature is two numbers, `r` and `s`.

`r` comes from a secret random number `k` that the signer picks for each
signature: `r = (g^k mod p) mod q`. `s` mixes the message hash, the private key
`x`, and that same `k`: `s = k^-1 * (H(m) + x*r) mod q`.

Two unknowns, `k` and `x`, in one equation. One signature alone cannot solve
for `x` except by guessing `k` and testing each guess, and `k` lives in a space
of size `q`, which is 160 bits wide. That search is real, it is just enormous.

Two signatures, same `k`, so both get the same `r`. That is visible on sight.
Then subtract the two `s` equations and `x` cancels out, leaving `k` alone:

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
oracle, no key file. The search does not disappear because it is impossible; it
disappears because the subtraction hands you the answer.

## Steps

### 1. The system, and a signer whose nonce repeats

```
$ python3 solvers/s6c43.py | sed -n '/^\[1\]/,/^\[2\]/{/^\[2\]/!p}'
[1] the system, and a signer whose nonce repeats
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
so equal `r` means equal `k`. That single line is the whole tell, and you can
spot it without doing any arithmetic.

### 2. The wrong move: guess the nonce, on a size where guessing finishes

```
$ python3 solvers/s6c43.py | sed -n '/^\[2\]/,/^\[3\]/{/^\[3\]/!p}'
[2] the wrong move: guess the nonce, on a size where guessing finishes
  ok   small group: q is 20 bits and g has order exactly q: True
  ok   small group: one signature alone, the search reaches the nonce: True
  ok   small group: the key built from that nonce reproduces y: True
  small group: 34299 candidates tried of 678228, this draw sat 5.1% in
  average over draws: half the space, about 2^159 for the 160-bit q
  ok   the real run: 0 of 200 sampled nonces reproduce the key: 0
```

If your instinct is "the nonce is a number, so count until you find it", this
step is where that instinct gets measured instead of dismissed. The solver
builds a second, deliberately tiny DSA system (q 20 bits, p 40) and runs your
instinct on one signature: guess `k`, derive `x = (s*k - H)*r^-1`, test
`g^x == y`. It works. It prints the candidate count it took.

Then it does the part that matters: this draw landed 5.1% into the space, which
was luck. Average over draws is half the space, and half of a 160-bit `q` is
about `2^159` candidates. The last line samples 200 random nonces in the real
group and finds that none of them reproduce the key, which is what 200 out of
`2^159` should look like.

So one signature does pin `k`. It pins it by search, and the search is the size
of the key space. The pair of signatures does not add information so much as it
replaces the search with one subtraction.

### 3. The break: one subtraction removes x, not k

```
$ python3 solvers/s6c43.py | sed -n '/^\[3\]/,/^\[4\]/{/^\[4\]/!p}'
[3] the break: one subtraction removes x, not k
  ok   recovered k equals the signer's nonce: True
  ok   recovered x equals the private key: True
  ok   modular inverses used by the recovery: 2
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

The third line counts the inverses the recovery actually called: 2, one for
`s1 - s2` and one for `r`. That number is a counter in the solver, not a claim
in this paragraph. Both are `pow(a, -1, q)`, Python 3.8 and later. If that
inverse raises, it means `s1 == s2`, which is not an attack, it is the same
signature twice.

### 4. Proof: sign a message of my own with the recovered key

```
$ python3 solvers/s6c43.py | sed -n '/^\[4\]/,/^\[5\]/{/^\[5\]/!p}'
[4] proof: sign a message of my own with the recovered key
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

### 5. Controls: what does not leak

```
$ python3 solvers/s6c43.py | sed -n '/^\[5\]/,/^\[6\]/{/^\[6\]/!p}'
[5] controls: what does not leak
  ok   with distinct nonces the formula still gives the reused k: False
  ok   the key it yields verifies the second signature: False
  ok   my signature also verifies the signer's own message: False
  ok   my signature verifies a tampered message: False
```

Read every label as "does the claim hold". Run the same recovery formula on two
signatures made with honest, distinct nonces and it does not hand back the
reused `k`, and the "key" it yields verifies nothing. The last two lines are the
one that a forgery-style defect would fail: the signature made with the
recovered key does not also pass for a message the signer never signed, and it
does not pass for a tampered one. Without these four lines, "I recovered the
key" could just mean "I computed something". The break needs the repeat.

### 6. Determinism

```
$ python3 solvers/s6c43.py | sed -n '/^\[6\]/,$p'
[6] determinism
  ok   second parameter run gives the same p and q: True
  ok   second recovery is the same integer: True
  x sha256 aede8862ee3c4796

22 passed, 0 failed
```

Same seeds, same domain parameters, same nonce, same recovered key, same hash.
The tally on the last line is the solver's own count, not a number typed here.

### 7. Same bytes twice, shown by diff

```
$ python3 solvers/s6c43.py > a.txt && python3 solvers/s6c43.py > b.txt && diff a.txt b.txt && echo identical
identical
```

Two runs, diffed. Nothing printed by `diff` plus the word it echoes means the
bytes are identical, and that is a claim about your machine and mine at once. A
break you cannot repeat is a story, not a break.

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
  numbers get longer. The small group in step 2 is a demonstration of the
  search, not a claim that a 20-bit DSA key is worth having.
- The keys come from seed strings so your run and mine print the same lines. A
  real keygen draws `x` and every `k` from the operating system's random source,
  which is exactly the part that fails in the wild.

## Exercise

Step 2 builds the small group at `SMALL_Q_BITS = 20`. Change that number to 24
and rerun the file. The candidate count will differ on every draw, and the last
printed line moves with it. Say what changes and what does not: which of the
printed numbers is a fact about the nonce, which is a fact about the space, and
which is a fact about luck.

## Reader log

**2026-11-18, converted to the typed shape and run by the control.** The
solver used to narrate: its own sentences sat inside the run's output, so a
reader comparing the file to the run had to check two kinds of thing in one
block. Those sentences now live in the paragraphs and every box holds commands
and numbers. Step 2 changed the most. It used to say "the search costs 2^160"
and print an exponent derived by dividing the key space by the sample size,
which is not how a search costs out; the small group replaces that with a
search that finishes and prints. Step 3's "two modular inverses" is now a
counter. Step 5's labels were inverted: each line read `... : False` for a
claim whose truth was what the reader had to work out, so the labels now name
the claim and `False` means the claim is false. That is the control's evidence,
not a reader's: nobody has read this version cold yet.

If you got stuck, the line you read twice is the useful thing to send, not a
summary. The question I want back from a cold reader: at which step did the
recovery stop being something you could check yourself and become something you
had to take on my word?