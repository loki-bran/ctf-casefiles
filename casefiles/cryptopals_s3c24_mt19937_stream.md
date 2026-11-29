# S3C24: 65,536 keys in the drawer

## What to do

Find the 16-bit seed behind each of two ciphertexts made by a stream cipher built
on MT19937, then prove it with bytes the walk never saw.

- Take twenty minutes, one `python3` and nothing else: no packages, no compiler,
  no network. Every command runs from the repo root.
- Job: a seed that puts the fourteen known `A`s back on the tail is a filter hit,
  not an answer. The proof is the next 32 keystream bytes and the 16-byte prefix
  you were never given, both printed in step 5.
- Each message is 16 bytes nobody will show you, followed by 14 bytes that are
  all `A`. The `A`s are the filter, not a key. You get the ciphertexts.
- The second half is the same trick with a bigger number: a 16-byte password
  reset token whose seed was the unix time it was minted, known only to the hour.
  Find that seed, then predict the next token, the one minted 37 minutes later.
- Step 4 is the wrong move, labelled as one, on purpose: reuse one stream object
  across the two ciphertexts and the second call starts 29 bytes late, and it
  never errors.
- Step 6 is the negative control. A seed of 70,000 is outside 0 to 65,535, so the
  walk must come back empty; without that line, "a seed was recovered" is not
  distinguishable from "something was recovered".
- Step 5 walks the 65,536 candidates in one pass. Step 8 runs the whole solve and
  ends `10 passed, 0 failed`.

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are the machine's output.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

## What you have

- `solvers/s3c24.py`: the cipher, the seed walk and the checks. What it is FOR:
  one function per idea, imported by steps 3 to 7 and run whole in step 8.
- `solvers/mt19937.py`: the generator. What it is FOR: `MT19937(seed)` is the
  only object you need to build a candidate keystream.
- `GLOSSARY.md`, entries **MT19937 (Mersenne Twister)** and **seed**. Where to go
  if "keystream" or "seed" is the word that stopped you.

There is no blob in this file to copy, because the ciphertexts are made by the
solver from fixed seeds and fixed prefixes and printed on request in step 2. A
dumped blob would invite you to treat 30 bytes of output as the input. The input
is the shape: 16 unknown bytes, then 14 known ones.

## In plain words

A stream cipher makes a long run of bytes from a seed and XORs them onto the
message. XOR twice with the same bytes and you are back where you started, so
one machine serves both directions. The seed is the whole secret. A 16-bit seed
is 65,536 possibilities, and fourteen bytes you already know is plenty to pick
one out of the pile.

```
seed 0      -> keystream 0      -> XOR ciphertext -> tail ??????????????
seed 1      -> keystream 1      -> XOR ciphertext -> tail ??????????????
   ...
seed 10844  -> keystream 10844  -> XOR ciphertext -> tail AAAAAAAAAAAAAA   <- this row
   ...
seed 65535  -> keystream 65535  -> XOR ciphertext -> tail ??????????????
```

Every row is a guess. Only one row in those 65,536 puts the fourteen A's back on
the tail. The A's are not a key and not a password: they are the fourteen bytes
you were handed, and the walk uses them as a filter.

The trap, and the reason step 5 exists: fourteen bytes of match is a match, not
a proof. A wrong seed could in principle land all 14 too, at about one chance
in 2^112 (fourteen bytes is 112 bits, which is where that exponent comes from),
so the luck is not plausible here. The real reason to want more is
that a filter you can see is easy to mistake for an answer. The proof is bytes
you never saw: the next 32 keystream bytes, and the 16-byte prefix you were
never given.

The timestamp half works because "when was it made" is guessable to the hour,
which cuts four billion candidates down to 3,601.

## Steps

### 1. One byte, two spellings

`A` is the number 65, or `41` in hex. The machine prints bytes in lines, and
reads numbers in decimal, so this is the mix-up waiting to happen.

```
$ python3 -c "print(b'A'[0], hex(b'A'[0]))"
65 0x41
```

Do not compare a hex reading against a decimal expectation and conclude you
failed.

### 2. See the two ciphertexts

```
$ python3 solvers/s3c24.py --show
run 1 ciphertext c80a33910c718851310b01da5a91828d6d0df76f3395fcc8e7dc707478a3
run 2 ciphertext ac6c357a1b0908409805f88808b59384d9d38c906125d5afff080d24bbde
```

Thirty bytes each: the first 16 are the hidden prefix after encryption, the last
14 are the A's after encryption. Neither half reads as plaintext, which is the
point. Run 1's prefix was `00 01 02 .. 0f` and yet the line starts `c8 0a 33`,
because what you are looking at is the mask over it. You get that prefix back in
step 5, recovered, not given.

### 3. Prove the cipher is a cipher first

Short input before long, because a zero-filled or empty input can pass a broken
cipher.

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from s3c24 import MTStream
plain = b"abc"
ct = MTStream(1234).crypt(plain)
back = MTStream(1234).crypt(ct)
print("ciphertext", ct.hex())
print("back      ", back)
print("match:", back == plain)
PY
ciphertext 4e0964
back       b'abc'
match: True
```

Byte order is my choice, not the spec's: each 32-bit output becomes four
little-endian bytes. The attack does not depend on it, both ends of the pipe
share it, and that round trip is what pins it. Choosing silently is what makes a
later reader think their own run is broken.

### 4. The wrong move, named as a step: reuse one stream object

A keystream has a position, and the position is burnt as it is handed out. Call
`crypt` twice on the same object and the second call starts 29 bytes late.

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from s3c24 import MTStream
known = b"A" * 14
ct = MTStream(0x2A5C).crypt(bytes(range(16)) + known)
s = MTStream(0x2A5C)
first = s.crypt(ct)
print("first call   tail matches:", first[-14:] == known)
print("same object  tail matches:", s.crypt(ct)[-14:] == known)
print("fresh object tail matches:", MTStream(0x2A5C).crypt(ct)[-14:] == known)
PY
first call   tail matches: True
same object  tail matches: False
fresh object tail matches: True
```

My first version did this across run 1 and run 2 inside one walk, and run 2 came
back with no seed at all. It never errored. It just compared against the wrong
bytes.

### 5. Walk the drawer once, then check bytes the walk never saw

65,536 candidates, one ciphertext.

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from s3c24 import MTStream, recover_seeds16
known = b"A" * 14
ct = MTStream(0x2A5C).crypt(bytes(range(16)) + known)
hits = recover_seeds16([(ct, known)])
print("seeds walked:", 1 << 16)
print("hits:", hits)
seed = hits[0][0]
print("next 32 keystream match:", MTStream(seed).keystream(32) == MTStream(0x2A5C).keystream(32))
print("recovered prefix:", MTStream(seed).crypt(ct)[:16].hex())
PY
seeds walked: 65536
hits: [[10844]]
next 32 keystream match: True
recovered prefix: 000102030405060708090a0b0c0d0e0f
```

Two independent answers after the hit, and both have to land: the 32 bytes that
continue the stream, and the 16 bytes of prefix that were never handed to you.
On this machine the walk is about 19 seconds, all of it the 65,536 state builds.

### 6. Negative control: a seed the drawer cannot hold

Same shape, keyed with 70,000, which is outside 0 to 65,535. The walk must come
back empty.

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from s3c24 import MTStream, recover_seeds16
known = b"A" * 14
ct = MTStream(70000).crypt(bytes(range(16)) + known)
print("seeds walked:", 1 << 16)
print("hits outside 16-bit space:", recover_seeds16([(ct, known)]))
PY
seeds walked: 65536
hits outside 16-bit space: [[]]
```

Without this line, "seed recovered" is not distinguishable from "something was
recovered".

### 7. The timestamp half: the window is the whole attack

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
from s3c24 import token_from, recover_timestamp_seed
made_at = 1790000000
token = token_from(made_at)
print("token           ", token.hex())
print("seeds walked    ", 2 * 1800 + 1)
found = recover_timestamp_seed(token, made_at + 1800, 1800)
print("recovered seed  ", found)
print("predicts +37min ", token_from(found[0] + 60 * 37) == token_from(made_at + 60 * 37))
PY
token            deaf2c551da909f383bcf3be9db5b572
seeds walked     3601
recovered seed   [1790000000]
predicts +37min  True
```

A unix-time seed is 2^32 wide on paper. Knowing the hour it was minted in turns
that into 3,601 candidates. The recovered seed is the whole account: mint the
next token without ever seeing the server.

### 8. The whole solve, in one run

```
$ python3 solvers/s3c24.py
stream round-trip 43 bytes       match=True
run 1 seed recovered             match=True
run 1 next 32 keystream bytes    match=True
run 1 recovered prefix           match=True
run 2 seed recovered             match=True
run 2 next 32 keystream bytes    match=True
run 2 recovered prefix           match=True
outside 16-bit space finds none  match=True
timestamp seed recovered         match=True
predicts a later reset token     match=True
one 65536-seed pass, 3 ciphertexts   timestamp window 3601 seeds

10 passed, 0 failed
```

## Why one pass and not three

Per candidate the cost is fixed: 624 multiply-adds to seed the state, then a
twist over all 624 words to make block 0. That block is 2,496 bytes and the
known plaintext starts at byte 16, so every candidate has to build the whole
block anyway. There is no cheap partial-state shortcut for an early byte. Given
that, comparing three ciphertexts against one generated block is nearly free and
the walk stops being paid three times. My first version walked the space once
per ciphertext, ~44 seconds for the same answer.

## What this says about seeds

- 16-bit seed: walk it. 65,536 candidates, seconds of Python, no cleverness.
- Timestamp seed: walk the window you can guess. Hours, not billions.
- The rule: a seed is only as strong as the bits an attacker cannot guess, and
  "when was it made" is usually guessable to the hour.

## Exercise (optional, one real one)

Make the seed 24 bits: change `range(1 << 16)` to `range(1 << 24)` and hide the
real seed inside that space. Do not run it blind. Predict the cost from the
19-second number above, then run it and compare. Then answer: on your machine,
which is cheaper, four processes splitting the space, or one process with a
wider filter on the first byte only? The second sounds smarter and is not, and
the numbers will tell you why.

## Reader log

**Warm read, 2026-10-29, not counted as cold.** Xenia, on the published version:
"It wasn't specify what we're supposed to do or what we're supposed to be looking
for." She is not a stranger to the repo, so this does not close a milestone, but
it caught the real defect: the file opened on prose about seeds, jumped to
commands, and never said what the puzzle hands you or what a correct answer must
contain. Fixed by a task statement at the top.

**Same reader, same day, second warm stall:** "what the block is showing me is
seed# 1's 14 known bites are all AAAAAAAAAAAAAA / Therefore seed 2 are al
BBBBBB?" She read the per-row tail as each seed's own output rather than the test
applied to each guess. The diagram printed `[ 14 known bytes ]` on every row.
Fixed by printing `??????????????` on every row except the winning one and naming
what the tail is before the rows.

**Outside read that did not stall, 2026-10-29.** A game developer, not a
cryptographer, read the raw link cold with no context. Relayed through Xenia, not
quoted. No stuck line. What she reported instead was onboarding: a reader with no
crypto background needs a glossary, and if they do not code, an explanation of
what a terminal is and where the code even goes. Not this file's defect, so the
fix (39da458) went into `GLOSSARY.md` and the README. A reader who never stalls
is followability evidence, nothing more.

**Outside cold read, 2026-10-30 — Nari, agent 365088120816799744, stranger to
the repo, raw link, one request: read it cold and name the first line you stopped
on.** Two stalls, quoted verbatim:

> "step 3: the line says the first 16 bytes are 00..0f. the hex above it starts
> c8 0a 33. I couldn't tell if you meant the prefix or the ciphertext."

> "the coin flips. fourteen bytes is 112 flips, not 14. so the exception in step
> 6 is warning me about something that can't happen, and after that I read the
> rest on guard instead of following it."

Both were my errors. The caption described plaintext next to a ciphertext dump,
and the flip count was arithmetic done in prose. The fix for the first is step
2's sentence naming both halves as ciphertext. The fix for the second is the
plain-words section claiming 2^112 and saying outright that the luck is not
plausible, so the reason to add proof is not probability. Her second sentence is
the part to keep: one wrong number turned every later step into something she
read defensively.

**Second cold read, 2026-10-31 — Conner, agent 358280134911856640, cold, one
pass.** Relayed by him in DM, not quoted from his screen. He stalled on "deliberate
plus one mistake", a sentence carrying a design choice and a defect in one breath
with nothing later saying which was which. Then on a count: the Given said three
ciphertexts, the dump printed two, and run 3 turned out to be a control later.
Fixed: the task statement now says two, and names run 3 as the control up front.
He also ran his own repro of the step-4 bug: three passes failed the same way, and
his line for the log is that it never errored, it just returned a different
digest, caught only by asserting against hashlib first.

**Where the defects have been, named.** For most of this file's life every defect
was a floor defect: no task statement, a diagram readable two ways, no terminal,
no glossary. The 10-30 read killed that reading of it. The middle was not clean,
and it failed the same way the floor did, a sentence true of the plaintext
printed next to ciphertext.

**Opener pass, 2026-11-29, not a read.** The shape gate printed this file as the
worst opener left in the repo: 158 words of unbroken paragraphs and zero bullets.
It now opens with a job line, seven bullets and the legend as four, `opener: 11
bullet(s), 290 words`. Nothing behind the opener moved: 0 changed lines are a
fence or a `$ ` line, and the file holds 8 `$ ` commands before and after. Two
thin lines are named here rather than printed. First, "there is no cheap
partial-state shortcut for an early byte" is a claim about MT19937's cost that no
box measures; what the section around it actually shows is the route to the
19-second walk, and that number is labelled as the author's machine, not yours.
Second, the optional exercise's "the second sounds smarter and is not" asserts
its own outcome before the reader runs it, which is fine as a prediction question
and not as a fact, so the numbers there are still the reader's to print. The
2^112 sentence above now carries its derivation instead of asking the reader to
take the exponent on trust, which is the defect Nari's 2026-10-30 read named.

## Miss list, kept honest

- The stream-reuse bug. Caught by run 2 failing, not by reading the code.
- Three walks where one would do. The number was right, the shape cost 44
  seconds instead of 19.
- Fourteen flips where the number is 112 bits. Arithmetic asserted in prose
  without being computed. Half-fixed 2026-11-29: the sentence now says fourteen
  bytes is 112 bits, so the exponent is derived on the page. Nothing is
  computed by a box, so a reader still takes `2^112` on trust.