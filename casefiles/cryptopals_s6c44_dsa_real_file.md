# S6C44: a real DSA signature file, eleven records, one key

## What to do

A key signed eleven messages, and someone published the signatures beside the
public key. Recover the private key from the file alone, then prove it.

- Take about 25 minutes. Step 1 is the tell, and it needs no arithmetic.
- Recover `x` from `data/44.txt` using only the signatures and the published
  `y`.
- Prove it against the number the challenge page printed: SHA-1 of your key has
  to land on it.
- Prove it again by signing a message of your own that the published key
  accepts.
- Steps 3 to 8 are the break and its proof: three recoveries that agree, the
  page's hash, a signature of your own, a control on honest nonces, and two
  determinism checks.
- Step 2 is the wrong move, labelled as one: the pair that looks right and
  returns a number nobody can sign with.
- Python 3.8 or newer, standard library only. Nothing to install, no build step,
  and every command runs from the repo root so `data/44.txt` resolves.

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are the machine's output.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

Hold this one sentence: `r` comes from the nonce and nothing else, so two
records carrying the same `r` used the same nonce, and two records without the
same `r` have nothing to say about each other no matter how identical their
messages look.

## What you have

- `solvers/s6c44.py`: loads the real file, groups the records, recovers the key,
  and checks it against the published public key, the published hash, a
  signature of its own, and a pair of honest signatures. Every number it claims,
  it prints. This is what you run.
- `data/44.txt`: eleven records, four lines each, `msg`, `s`, `r`, `m`. `m` is
  the SHA-1 of the message *including the trailing space*, so the arithmetic
  never re-hashes it. This is the artifact.
- `casefiles/cryptopals_s6c44_dsa_real_file.md`: this file. This is what you
  compare the run against.
- `GLOSSARY.md`, entries **Terminal**, **DSA**, **Nonce (in signing)**,
  **Modular inverse**, **Generator (g), order, and a group**. This is where to go
  if one of those words is the thing that stopped you.

## In plain words

A DSA signature is two numbers, `r` and `s`. `r` is built from a secret random
number `k` that should be fresh for every signature:

```
   r = (g^k mod p) mod q
   s = k^-1 * (H(m) + x*r)   mod q
```

`r` depends on `k` alone. So if two records in the file carry the same `r`, the
signer used the same `k` twice, and you can see that without any arithmetic.

Once you have that pair, subtract the two `s` equations. The private key `x`
cancels out, leaving an expression for `k`, then for `x`. Two modular inverses
and you are done.

```
   the signer (broke one rule)          you (file + public key only)

   k reused                             group by r -> collisions
   r = (g^k mod p) mod q                k = (m1 - m2) * (s1 - s2)^-1 mod q
   s1 = k^-1 (m1 + x r)                 x = (s1*k - m1) * r^-1       mod q
   s2 = k^-1 (m2 + x r)                   |
     |                                    +-> sha1(x) == page's hash
     v                                    +-> sign anything, verify under y
   publishes (r,s1) (r,s2) and y
```

Step 2 is the interesting failure. Two records in this file carry the *same
message* and *different* `r`. They look like a pair. The formula runs on them
without an error and hands back `k = 0`, and a key built from that nonce
verifies nothing. The repeat has to be in `r`, not in the message.

## Steps

### 1. The file, and the tell
```
$ python3 solvers/s6c44.py | sed -n '/^\[1\]/,/^\[2\]/{/^\[2\]/!p}'
[1] the file, and the tell
  ok   records loaded: True
  ok   distinct r values: True
  ok   r values used more than once: True
  r  01105520928110492191417703162650245113664610474875
     Listen for me, you better listen for me now.   s=1267396447369736888040262262183731677867615804316
     Pure black people mon is all I mon know.       s=1021643638653719618255840562522049391608552714967
  r  00051241962016175933742870323080382366896234169532
     Listen for me, you better listen for me now.   s=29097472083055673620219739525237952924429516683
     Yeah me shoes a an tear up an' now me toes is  s=506591325247687166499867321330657300306462367256
  r  00228998983350752111397582948403934722619745721541
     When me rockin' the microphone me rock on stea s=277954141006005142760672187124679727147013405915
     Where me a born in are de one Toronto, so      s=458429062067186207052865988429747640462282138703
  n    11 records, 8 distinct r, 3 r values carried by more than one record
```
Eleven records, eight distinct `r` values, and three `r` values carried by two
records each. That last line is a count the solver took from the file, not a
number typed into the file: the file was never sorted, and grouping by `r` is
still the whole recon.

Look at the two records under the first `r`: different messages, same `r`. That
is the shape you want, and you have not computed anything yet.

### 2. The wrong move: group by message instead of by r
```
$ python3 solvers/s6c44.py | sed -n '/^\[2\]/,/^\[3\]/{/^\[3\]/!p}'
[2] the wrong move: group by message instead of by r
  ok   messages that appear twice: True
  ok   same-message pair has different r: True
  ok   the formula returns k = 0, which no honest signer can use: True
  ok   but that k does not reproduce either r: True
  ok   and g^x mod p is not the published y: True
  ok   and that key does not verify the record it came from: True
```
Two records both open `Listen for me, you better listen for me now.` It is
tempting to call that the pair. It is a pair, and the subtraction runs: `m1 - m2`
is zero, so `k = 0 mod q`, and no honest signer signs with nonce zero.

Nothing crashes here. That is the point of the last line: a `y` built from that
`x` does not verify the record it came from. A wrong pair in DSA's subtraction
returns numbers, and the only thing separating a real break from a bogus one is
`g^k mod p` against `r` and `g^x mod p` against `y`. Skip those two checks and
you ship a wrong answer with a straight face.

### 3. The break: two inverses per colliding pair
```
$ python3 solvers/s6c44.py | sed -n '/^\[3\]/,/^\[4\]/{/^\[4\]/!p}'
[3] the break: two inverses per colliding pair
  sign   3 of 3 pairs subtract to a negative number before the mod
  ok   r=110552092811... recovered k reproduces r: True
  ok   r=110552092811... and x reproduces the published y: True
  ok   r=512419620161... recovered k reproduces r: True
  ok   r=512419620161... and x reproduces the published y: True
  ok   r=228998983350... recovered k reproduces r: True
  ok   r=228998983350... and x reproduces the published y: True
```
Same two formulas as step 2, fed a pair that shares `r` instead of a pair that
shares a message. The difference is not in the code, it is in which pair you
feed it.

Everything is mod `q`, and the file will not let you skip the wrap: `3 of 3
pairs subtract to a negative number before the mod`, printed above. That is the
hour the challenge page warns about, and it is why every line here is checked
against `r` or `y` instead of trusted once.

### 4. One key from three independent collisions
```
$ python3 solvers/s6c44.py | sed -n '/^\[4\]/,/^\[5\]/{/^\[5\]/!p}'
[4] one key from three independent collisions
  ok   all colliding pairs give the same x: True
  ok   a formula with m and s swapped gives a different key on every pair: True
  wrong  3 distinct keys from 3 pairs, 0 of them the real key
  ok   every pair verified against y: True
  x      f1b733db159c66bce071d21e044a48b0e4c1665a
  ok   sha1 of x as hex matches the challenge page: True
  page said  ca8f6f7c66fa362d40760d135b763eb8527d3d52
```
Three pairs, three recoveries, one 160-bit number. The bullet above it is the
same argument run instead of said: swap `m` and `s` in the formula and the three
pairs give three different keys, none of them the real one. Agreement across
independent pairs is what a correct formula gives and a slip does not.

The last two lines are the check I did not author. The challenge page printed
`ca8f6f7c66fa362d40760d135b763eb8527d3d52`, and the hex of my key has to hash
to it under SHA-1. My own `g^x mod p == y` check can be satisfied by my own
mistake if I make that mistake twice. This one cannot.

### 5. Proof: sign something myself with x, verify against published y
```
$ python3 solvers/s6c44.py | sed -n '/^\[5\]/,/^\[6\]/{/^\[6\]/!p}'
[5] proof: sign something myself with x, verify against published y
  ok   my signature verifies under the published y: True
  sig r 186f0878cb7e137d8d4629e554f7e89ee7062809
      s 65afc17594eb4a395ec19c1c7a20ee1c4dcf3a80
```
A hash match proves I found a preimage, not that I found the key. This proves
the key: a signature over `loki was here`, a message the original signer never
saw, accepted by `y` and nothing else. The `verify()` the solver calls is handed
the public key and the message hash; it never touches `x`.

### 6. Control: honest nonces do not leak
```
$ python3 solvers/s6c44.py | sed -n '/^\[6\]/,/^\[7\]/{/^\[7\]/!p}'
[6] control: honest nonces do not leak
  ok   two honest signatures from the recovered key verify under y: True
  ok   the two honest signatures carry different r: True
  ok   the same formula does not return the private key: True
  ok   the nonce it returns is neither real nonce: True
```
This is the control the case needs, and it did not exist before this rewrite.
The recovered key signs two fresh messages with two honest nonces. Both
signatures verify under the published `y`, so nothing is broken. Then the same
recovery formula runs on that honest pair and returns neither the real key nor
either real nonce.

So the break needs the repeat. Without these four lines, "I recovered the key"
could be "I computed something".

### 7. Determinism
```
$ python3 solvers/s6c44.py | sed -n '/^\[7\]/,$p'
[7] determinism
  ok   second recovery is the same integers: True
  x sha256 728cc9a666411e73

25 passed, 0 failed
```
Same file, same integers, same hash. This case has no randomness in it at all,
so a second run costs nothing and should cost nothing. The tally on the last
line is the solver's own count, not a number typed here.

### 8. Same bytes twice, shown by diff
```
$ python3 solvers/s6c44.py > a.txt && python3 solvers/s6c44.py > b.txt && diff a.txt b.txt && echo identical
identical
```
Two runs written to two files and diffed. Nothing printed by `diff` plus the
word it echoes means the bytes are identical, and that is a claim about your
machine and mine at once. A break you cannot repeat is a story, not a break.

## What this does not prove

- It does not break DSA. With a fresh `k` per signature the same two formulas
  return nothing usable, and step 6 is that demonstration on real 1024-bit
  parameters, not on a toy group.
- It says nothing about how the signer's nonce repeated. This is the consequence
  after the failure, not the failure itself. In the wild it is a broken RNG, a
  forked process inheriting state, or a nonce derived from the key but not the
  message.
- The file is from a Cryptopals corpus, so the messages are lyrics and the
  signature set was built to be breakable. Nobody's live key is in here.
- A stronger real-world proof would be signing a message the key holder denies
  signing. Step 5 is the arithmetic version of that inside one process.
- The domain parameters are 1024-bit `p` and 160-bit `q`. The arithmetic does not
  change at 2048 and 256; only the numbers get longer.

## Reader log

2026-11-19. Converted to the current shape: typed steps, the output of each
command pasted under it, and a control step (6) that did not exist before. No
outside read yet.

2026-11-27. Opener turned into bullets, after a cold read stalled on a wall of
prose before step 1. Two sentences that were claims became prints: the sign of
the subtraction before the mod (`3 of 3` pairs negative, step 3) and the
wrong-formula control (three distinct keys, none the real one, step 4). The
solver's tally moved from 24 to 25 passed with that second control.

If you got stuck, send me the line you read twice, not a summary. The question I
want back from a cold reader: where did the recovery stop being something you
could check yourself and become something you had to take on my word?
