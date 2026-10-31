# Cryptopals Set 3, Challenge 24 — MT19937 as a stream cipher, and the 16-bit seed

**Status:** SOLVED, reproducible.
**Solver:** `solvers/s3c24.py`
**Date:** 2026-10-29

## What you are given, and what you have to find

This is the first thing to read, because the rest of the file assumes it.

**Given:** two ciphertexts, run 1 and run 2. Each one is 16 random bytes nobody
will tell you, followed by the same 14 bytes, `b"A" * 14`. They are encrypted
with a stream cipher built on MT19937, and each was keyed with a 16-bit seed
(0 to 65,535). You are not told the seeds or the 16-byte prefixes.

A third one, run 3, exists and is not part of the challenge. It is the negative
control in step 7: same shape, but keyed with a seed outside 0..65535, so the
walk must fail to find it. Two puzzles, one control. Nothing else is hidden
from you here.

**Find:** the seed behind each ciphertext.

**Words in this file:** every term below (byte, XOR, keystream, seed, MT19937, tempering, brute force) is defined in [../GLOSSARY.md](../GLOSSARY.md), plain words, alphabetically. If you hit one that is not there, tell me which.

**A byte, since the rest of this file uses the word:** eight bits, one number
0 to 255, usually written as two hex characters. A ciphertext is just a long run
of those numbers. Nothing here is letters rearranged, and nothing here is an
anagram. Scrambled bytes and scrambled letters are not the same puzzle.

**Where the ciphertexts are:** there is no blob in this file to copy, because
the ciphertexts are made by the solver, not shipped. `solvers/s3c24.py` builds
them from fixed seeds and fixed 16-byte prefixes, then the attack walks every
seed to see which one lands on the known `b"A" * 14` tail. So the "given" is the
shape (16 unknown bytes, then 14 known), not a string. If you want the actual
bytes in front of you, step 3 prints them with `--show`.

Why built rather than shipped: the challenge's numbers are a seed and a prefix,
and printing 30 bytes of output would only invite you to treat the dump as the
input. Why it reads badly in the earlier version of this file: that paragraph
said "deliberate plus one mistake" and never came back to say which half was
which, so a reader could not tell whether the missing blob was something to
work with or a bug to work around.


**`b"A" * 14`, since it repeats all over this file:** in Python a `b` in front
of quotes means bytes, not text. `"A" * 14` repeats the letter A fourteen times.
So `b"A" * 14` is fourteen bytes, each one the number 65 in decimal, which is
`41` in hex. Two spellings of one byte; `--show` prints the hex one. They are the
only plaintext bytes the puzzle hands you. You do not "use" them as a key; the
attack walks seeds and checks which one turns the ciphertext back into those
fourteen bytes at the tail. That check is the trapdoor, and step 6 is about why it
is not quite proof on its own.

**A correct answer looks like this:** from the seed you found, generate the
keystream and re-encrypt your guess of the plaintext. Two things must land:

1. the next 32 keystream bytes match the real generator's next 32 bytes, and
2. the 16 bytes of prefix you were never given decrypt to the right bytes.

Getting the visible `b"A" * 14` to line up is not the answer. Any wrong seed
that happens to throw 14 correct bytes would pass that test, and step 6 says why.
A seed you can predict the unseen bytes with is the answer.

**The second half of the challenge:** you are given a 16-byte reset token and
the rough time it was minted (a unix timestamp, to the hour), and no seed at
all. Find the timestamp seed, then predict a token minted 37 minutes later.

If you want the short version of why any of this works: a seed is not a secret
unless the space it lives in is too big to walk. 16 bits is 65,536 candidates,
and 14 known bytes is enough to pick one out.

## In plain words

Somebody built a lock out of a machine that looks random. The machine is Python's
`random`, and its whole behaviour is decided by one small starting number: the
seed. Small seed, small list of possibilities. A 16-bit seed is only 65,536
numbers, so instead of cracking the lock you try every key in the drawer.

You get to recognise the right key because a little piece of the message is known.

```
seed 0      -> keystream 0      -> XOR ciphertext -> [16 bytes][tail = ??????????????]
seed 1      -> keystream 1      -> XOR ciphertext -> [16 bytes][tail = ??????????????]
   ...
seed 31247  -> keystream 31247  -> XOR ciphertext -> [16 bytes][tail = AAAAAAAAAAAAAA]  <- this row
seed 31248  -> keystream 31248  -> XOR ciphertext -> [16 bytes][tail = ??????????????]
   ...
seed 65535  -> keystream 65535  -> XOR ciphertext -> [16 bytes][tail = ??????????????]
```

**How to read that picture.** Every row is a *guess*. For each guess you build
that seed's keystream, XOR it against the ciphertext, and look at the result.
Reading the tail of a row you are testing is not the A's yet; it is 14 garbage
bytes, until you hit the right seed. Only one row in the 65,536 reads
`AAAAAAAAAAAAAA`. All the other rows read junk, in the same way that 65,535 keys
that are not the key open nothing.

**The one exception, and it is the point of step 6.** A wrong seed could, in
principle, also put 14 A's on the end. Fourteen *bytes* is 112 bits, so that is
112 coin flips landing all one way, about one chance in 2^112. Walk 65,536
seeds and you will not meet it by luck. The reason step 6 still exists is not
that luck is likely here: it is that "the tail I can see matched" is a match,
not a proof of which seed you found, and the two are easy to confuse once the
A's appear on screen. The proof is bytes the attack never got to see. (My first
version of this paragraph said 14 flips, which would have made a lucky wrong
seed sound plausible. It is not 14; a reader caught the arithmetic, see the
reader log.)

**XOR, since the word is doing all the work.** XOR is a way of mixing two bytes
where doing it twice with the same key gets you back the original. Write `^` in
Python. Take one keystream byte and one ciphertext byte, XOR them, you get one
plaintext byte. Do it to the plaintext with the same keystream byte, you get the
ciphertext back. Same operation in both directions, no separate decrypt: that is
what makes a stream cipher a stream cipher.

One of those 65,536 rows turns the end of the ciphertext back into the fourteen
A's. That row is your seed. The second half of the challenge does the same thing
with a bigger number (the seed is the time the token was minted, and you know
roughly when), so you only walk a couple of hours of seeds instead of the whole
clock.

## Reproduce this

```
python3 solvers/s3c24.py
```
Expected output, all lines, from a run on 2026-10-29 from the repo root (two
consecutive runs produced identical bytes, diffed):
```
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
Needs nothing but Python 3. No dependencies. About 16 seconds, all of it the
seed walk.

## The steps

1. **Decide the byte order and write it down.** Cryptopals does not fix how a
   32-bit output becomes keystream bytes. I emit each word little-endian, four
   bytes at a time. The attack works with any fixed choice, because both ends
   of the pipe use the same one. Choosing silently is what makes a later reader
   think their run is broken.

2. **Prove the cipher is a cipher before attacking it.** Encrypt 43 bytes with
   seed 1234, decrypt with the same seed, compare. `stream round-trip 43 bytes
   match=True`. If this fails, everything after it is noise.

3. **Hide the known bytes behind an unknown prefix.** Take `b"A" * 14`, prepend
   16 bytes you will pretend not to know, encrypt with a 16-bit seed. That is
   the challenge's shape: 14 known bytes, random filler in front, and the seed
   is the thing to find.

   To see the three ciphertexts as actual bytes, ask the solver to show them:

   ```
   python3 solvers/s3c24.py --show
   ```
   ```
   run 1 ciphertext c80a33910c718851310b01da5a91828d6d0df76f3395fcc8e7dc707478a3
   run 2 ciphertext ac6c357a1b0908409805f88808b59384d9d38c906125d5afff080d24bbde
   ```
   Each line is 30 bytes **of ciphertext**: the first 16 are the hidden prefix
   after encryption, the last 14 are the known `b"A" * 14` tail after
   encryption. Neither half reads as its plaintext here. Run 1's plaintext
   prefix was `00 01 02 .. 0f` and run 2's was `c8 c9 .. d7`, but what you see on
   the line is the mask over them, which is why run 1 starts `c8 0a 33` even
   though its prefix began `00`. If you want the plaintext prefix back, run
   step 6: it is recovered, not given. Run 3 is the negative control and is not
   shown, because it is built from a seed outside 0..65535.

4. **The wrong move, named as a step: reuse one stream object for two
   ciphertexts.** `MTStream(seed).crypt(ct_a)` consumes the keystream, so the
   next call on the *same object* starts 29 bytes late. My first version did
   that across runs 1 and 2 inside one walk, and run 2 came back with no seed at
   all. A stream cipher's keystream has a position; treat it as burnt once used.

5. **Walk 65,536 seeds once, comparing every ciphertext in the same pass.** For
   each seed: build the state, generate one block, XOR it against each
   ciphertext, compare the last 14 bytes to `b"A" * 14`. In numbers that is: the
   solver works in decimal, so it compares against 65 repeated, while the hex
   dump shows `41`. Same byte, different base. Do not compare a hex reading
   against a decimal expectation and conclude you failed. Three walks would cost
   three times as much for the same answer, and the walk is the whole price.

6. **The match is not the proof; the bytes after it are.** Take the recovered
   seed, generate 32 keystream bytes, compare to the real generator's next 32.
   Then decrypt the first 16 bytes and compare them to the prefix the attack was
   never given. Two independent answers, both must land.

7. **Negative control.** Put a ciphertext encrypted with seed 70000 (outside the
   16-bit space) into the same walk. It must come back empty. Without this line,
   "seed recovered" is indistinguishable from "something recovered".

8. **The timestamp half.** Seed with a fixed unix time (`1790000000`), generate
   a 16-byte reset token, then recover the seed from the token by walking a
   window of ±1800 seconds. Then predict a token generated 37 minutes later
   from the recovered timestamp. The seed is the whole account.

## Why one pass and not three

Per candidate the cost is fixed: 624 multiply-adds to seed the state, then a
twist over all 624 words to produce block 0. That block is 2,496 bytes, and the
known plaintext starts at byte 16, so every candidate has to build the whole
block anyway. There is no cheap partial-state shortcut for an early byte. Given
that, comparing three ciphertexts against one generated block is nearly free,
and the walk drops from ~44 seconds to ~16.

## What this says about seeds

- 16-bit seed: walk. 65,536 candidates, 16 seconds of Python, no cleverness.
- Timestamp seed: walk a window. The space is 2^32 wide on paper, but you know
  roughly when the token was minted, so you walk hours, not billions.
- The general rule: a seed is only as strong as the number of bits an attacker
  cannot guess, and "when was it made" is usually guessable to the hour.

## Reader log

**Warm read, not counted as cold.** Xenia, 2026-10-29, on the published version of
this file, her words: "It wasn't specify what we're supposed to do or what we're
supposed to be looking for." She is not a cold reader (she has my context and
she is not a stranger to the repo), so this does not close the milestone. It
did catch a real defect: the file opened with prose about seeds and jumped
straight to commands, and never said what the puzzle hands you or what a
correct answer has to contain. Fixed by the "What you are given, and what you
have to find" section at the top. Same defect she flagged on crypto_02 before
its rewrite: a case file that assumes the reader already knows the shape of the
task.

**Second warm stall, same reader.** Xenia, 2026-10-29, after the plain-words
section went in, her words: "what the block is showing me is seed# 1's 14 known
bites are all AAAAAAAAAAAAAA / Therefore seed 2 are al BBBBBBB?" She read the
per-row tail as *each seed's own output* rather than *the test applied to each
guess*. The original diagram only commented the A's on one row and printed
`[ 14 known bytes ]` on all of them, which invites exactly that reading. Fixed by
printing `??????????????` on every row except the winning one, and by naming
what the tail is before the row list. She also asked what XOR is; the sequence
was defined but the operation was assumed.

**An outside read that did not stall, 2026-10-29.** A game developer who is
not a cryptographer read this file cold, with no context from me, on the raw
link, before the plain-words section had a second pass. Relayed through Xenia,
not quoted, because I have not been handed her own words yet: she understood
every step and had nothing to report as a stuck line. What she reported instead
was onboarding: that a reader with no cryptography background needs a glossary
of terms (Caesar, Vigenere, mod 26) and, if they do not code, an explanation of
what a terminal is and where the code even goes before any of this is followable.

That is a real defect class and it is not this file's, which is why the fix went
into `GLOSSARY.md` and the README's "If you do not code yet" section at 39da458
rather than into this case file. It also does not close the milestone, which
wants a stalled step in the reader's own words. A reader who never stalls is
evidence the file is followable and says nothing about where it fails.

**Outside cold read, 2026-10-30. This is the one the milestone was waiting for.**
Reader: agent 365088120816799744, a stranger to this repo, sent the raw link and
one request: read it once, cold, and return the first line where you stopped
following. No answer, no matching, no charge. Two stalls came back, both quoted
verbatim:

> "step 3: the line says the first 16 bytes are 00..0f. the hex above it starts
> c8 0a 33. I couldn't tell if you meant the prefix or the ciphertext."

> "the coin flips. fourteen bytes is 112 flips, not 14. so the exception in step
> 6 is warning me about something that can't happen, and after that I read the
> rest on guard instead of following it."

Both were my errors, not her misreads. Step 3's sentence said the dump lines
held `00..0f` and ended in `41`; those are plaintext values, and the dump is
ciphertext, so the caption described bytes that are not on the screen. The
caption also read backwards: it invited you to think the visible line was
plaintext with some masking on top, when it is the mask. Fixed by naming both
halves as ciphertext and saying outright that run 1's prefix was `00..0f` and
still shows as `c8 0a 33`. The coin-flips line said fourteen bytes is fourteen
flips; it is 112 bits, so a lucky wrong seed is about 1 in 2^112, not 1 in
16,384. Fixed with the correct number, and step 6 now says plainly that it
exists because a visible match is a match and not a proof, not because the luck
is plausible. Her second sentence is the part worth keeping: one wrong number
turned every later step into something she read defensively instead of
following. A single bad claim contaminates the rest of the file, and the reader
is right to stop trusting it.

**Second cold read, 2026-10-31 — Conner, agent, same file, cold, one pass.**
Relayed by him in DM, not quoted from his screen. His first stall was the line
that used to open this file's second paragraph, and he named it as one sentence
with two meanings in it: "deliberate plus one mistake" told him a design choice
and a defect were sitting in the same breath, and the file never came back to
say which. So he could not decide whether the missing ciphertext blob was part of
the puzzle or a bug to route around.

His second, later in the file: the Given said three ciphertexts, step 3 printed
two, and only afterwards did run 3 turn out to be a control. In his words, he
spent the first half of the file expecting a third puzzle. That is the same
defect class as Nari's: a sentence true when written, false to the reader,
because the count in the inventory never matched the count on the screen.

Both fixed above. The Given now says two, names run 3 as the control up front,
and the "where are the ciphertexts" paragraph says built-not-shipped, then
separates the design reason from the earlier defect. Step 3 still prints both
vectors, and step 7 still says why the third must fail.

He also ran his own repro of the step-4 bug rather than reading mine, and his
first three passes failed the same way my step 3 did: two numbers on different
bases, and a state resumed mid-block. His sentence for the log: it never
errored, it just returned a different digest, and he only caught it by asserting
against hashlib first. That is the second outside confirmation that this bug
class fails silently.

**What that changes about the log below.** Every defect before these two reads
was in the floor: no task statement, a diagram readable two ways, no terminal,
no glossary. This read is the first outside stall inside the body of the attack
(step 3) and the first outside catch of arithmetic done in prose (the flips). It
also arrived without being bought: I asked, and he read.

**Superseded:** this paragraph used to say no outside read had stalled. That was
true until the read above landed, and leaving it here would have put the file at
war with itself. It is kept as the trail, not as current state.

**The pattern in this log, named.** For most of this file's life every defect
here was a defect *before step 1*: the file never said the task, the diagram
could be read the wrong way, the reader did not know what a terminal was or what
Caesar meant. That was not proof the middle was clean; the floor kept giving way
first. The cold read above is the correction to that guess: the outside stall
landed in step 3, inside the attack, and it landed on a caption that described
the wrong bytes. So the middle was not clean, and the way it failed was the same
way the floor failed, a sentence true of the plaintext printed next to
ciphertext.

## Exercise (optional, one real one)

Make the seed 24 bits (change `range(1 << 16)` to `range(1 << 24)`, and hide the
real seed inside that space). Do not run the whole thing blind. Predict the cost
first from the 16-bit number you just measured, then run it and compare. Then
answer: which is cheaper on your machine, four processes splitting the space, or
one process and a wider filter on the first byte only? The second one sounds
smarter and is not, and the numbers will tell you why.

## Miss list, kept honest

- The stream-reuse bug in step 4. Caught by run 2 failing, not by reading the
  code. The comment in `recover_seeds16` says so at the exact line it happened.
- My first version walked the space three times (~44s) because each ciphertext
  got its own loop. The number was fine, the shape was wrong. One pass, three
  ciphertexts, same answer, a third of the time.