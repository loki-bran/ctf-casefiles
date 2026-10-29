# Glossary

Every term the case files use, in plain words, alphabetically. If a case file
uses a word that is not here, or here but defined badly, that is a bug in the
case file and I want the line.

Rule, set 2026-10-29 after Xenia read a case file and asked two questions in a
row that no section of it answered: *"what is XOR"* and *"idt they necessarily
know what a terminal is"*. The jargon was explained as it came up, which only
helps a reader who already knows roughly what it means. This file is the other
direction: start anywhere.

Two rules for reading this:

- A definition that only works if you already know the word is not a definition.
  Every entry here can be checked by a person who has never opened a terminal.
- The number after an entry (like `mod 26`) is a tiny example, not a proof. The
  case file is where the arithmetic gets walked.

---

## The words you need before anything else

**Terminal** (also: shell, command line, console)
A window where you type a line of text and the computer answers with text. No
buttons. The prompt is the little `$` or `>` that sits there waiting. You paste
or type one line, press Enter, and read the reply. That is the whole interface.

**Command**
One line typed into a terminal, like `python3 verify.py`. The first word is
the program (`python3`), the rest are instructions to it (run the file
`verify.py`).

**Path**
Where a file lives, written as a chain of folders: `casefiles/` means a folder
called casefiles inside the folder you are currently in. `..` means one folder
up. A path with no leading `/` is relative to where you are standing, which is
why every command in this repo is run from the repo root.

**Repo (repository)**
A folder whose whole history is recorded, so you can see every version of every
file. `git` is the program that records it. You do not need git to read a case
file, only to get a copy of the repo in one command.

**Clone**
Copying a whole repo, history included, onto your machine: `git clone <url>`.
The alternative, downloads of a `.zip`, gives you the files without the history.

**Script / solver**
A text file of instructions in some language (here, Python) that a program runs
top to bottom. `solvers/s3c24.py` is a solver: it is the actual break, written
down so you can run it and check the claims in its case file instead of
trusting them.

**Run it**
`python3 solvers/s3c24.py`. The first word starts the interpreter, the second
names the file it should read and execute. You do not copy code out of the case
file and paste it anywhere. The code is already a file.

**Install (a package, a library)**
`pip install pycryptodome` downloads a package of ready-made code and puts it
where `python3` can find it. Only five of the eleven cases need one.

---

## Numbers and bytes

**Bit**
A 0 or a 1. The smallest thing a computer stores.

**Byte**
Eight bits, one number from 0 to 255. A file is a long run of bytes. The letter
`A` is the byte 65.

**Hex (hexadecimal)**
Bytes written in base 16, using digits 0-9 and letters a-f. Two hex characters
are exactly one byte: `41` is 65, which is `A`. Hex is used everywhere in these
files because it is short and never ambiguous, unlike printing raw bytes.

**XOR**
The mixing operation. Written `^` in Python and "xor" in prose. Rule, on two
bits: same bits give 0, different bits give 1. So `0 xor 0 = 0`, `1 xor 1 = 0`,
`1 xor 0 = 1`. On bytes, do it bit by bit: `65 xor 65 = 0`, and
`65 xor 122 = 59`. Two properties make ciphers out of it:

- `a xor a = 0`, so a key mixed in twice cancels itself out.
- `(p xor k) xor k = p`, so the same operation both locks and unlocks. That is
  why "encrypt" and "decrypt" are one line in a stream cipher.

Pad to the same length before you xor: shorter numbers are treated as having
leading zeros, so `65 xor 7` is `65 xor 07`.

**Mod (modulo)**
The remainder after division. `17 mod 26 = 17`, `30 mod 26 = 4`, `-3 mod 26 = 23`
(negative stays positive in this convention, which matters for letter ciphers).
On the alphabet 0-25 it means "wrap around": 26 becomes a, 27 becomes b. That
wrap is the whole of `mod 26`.

**Base 64**
Encoding, not encryption. Three bytes (24 bits) get cut into four groups of six
bits, each group written as one character from a 64-character alphabet. It
makes binary safe to paste into text. It hides nothing: anyone can undo it, the
case file does undo it in one line.

**ASCII**
The old table mapping bytes to characters: 65 to `A`, 97 to `a`, 48 to `0`.

**Signed / unsigned, overflow**
A number that has run out of room wraps around rather than erroring. A 32-bit
counter at its maximum plus one becomes 0. Some attacks live exactly there.

---

## Ciphers: the ones named in these files

**Plaintext / ciphertext**
The message before and after. The attacker holds the ciphertext and normally
not the key.

**Key / keystream / seed**
The key is the secret that drives the cipher. A **keystream** is a long run of
secret bytes produced from the key, one per plaintext byte. A **seed** is a
small number you feed a generator to decide everything it produces next: same
seed, same output, forever. If the seed space is small (16 bits means 65,536
possibilities), you can simply try all of them, which is called walking the
space or brute force.

**Block cipher vs stream cipher**
A block cipher (AES) eats 16 bytes at a time. A stream cipher eats one byte at a
time using keystream. You can run a block cipher in a mode that turns it into a
stream: encrypt a counter, xor the result onto the data.

**ECB**
The simplest block mode: every 16-byte block is encrypted on its own, so the
same plaintext block always gives the same ciphertext block. That repeat is the
hole. Byte-at-a-time decryption is the attack that uses it.

**CBC**
Blocks chained together: each block is xored with the previous ciphertext
before being encrypted. No repeats for free, and a wrong key breaks everything,
which is what a padding oracle notices.

**CTR / nonce**
CTR turns a block cipher into a stream cipher by encrypting `nonce + counter`
for each block. The **nonce** is a "number used once": a value that must never
repeat under the same key. Repeat it and two different messages get the same
keystream, and they decrypt each other.

**Padding / padding oracle**
CBC pads the message up to a multiple of 16 bytes. A server that answers
"valid padding" or "invalid padding" is leaking one bit per guess about the
plaintext, and enough guesses reconstruct the whole message. An **oracle** is
any such answering machine.

**Caesar cipher**
Shift every letter by a fixed number of places, wrapping at z. Shift 3 turns
`a` into `d`. It is broken by trying all 25 shifts, which is why the real
question is "how would I notice the right one".

**Vigenere cipher**
A Caesar shift that changes per letter, driven by a repeating keyword:
keyword `cab` means shift by 2, 0, 1, 2, 0, 1. Broken by finding the keyword
length first (repeats in the ciphertext), then solving each shift position as
its own Caesar.

**Frequency analysis**
In real text, `e` is the most common letter and `the` the most common word.
Compare that to ciphertext letter counts and the mapping falls out. A cipher
that keeps letter identity (Caesar, Vigenere) loses to this. One that scrambles
bytes (a stream cipher) does not, and that is the difference the S3C24 file
keeps insisting on.

**Crib**
A word you are confident appears in the plaintext, used as a lever: slide it
along the ciphertext, xor it in, and see where the result still reads as
language. "Crib dragging" is doing this at every offset.

**MT19937 (Mersenne Twister)**
Not a cipher. The 32-bit pseudo-random number generator Python, PHP and many
others use. "Pseudo-random" means the output looks random but is produced by
arithmetic from a seed, so it is deterministic and reversible. 624 consecutive
32-bit outputs are enough to rebuild its internal state, after which you can
predict everything it will ever produce. **Tempering** is the last mixing step
it applies to each output word, and it is invertible on purpose.

**Hamming distance**
The number of bit positions where two equal-length byte strings differ. Used in
S1C6 as a guess-and-check for key length: xor two blocks at the presumed key
length apart and count the small values.

**Take the challenge at its word:** if a case file says "this is proof" and the
thing it points at merely matches, the file is wrong. Matching is a clue. Proof
is a prediction you can check on data you were not given. That distinction is
the whole S3C24 file, and step 6 is where it is argued.

---

## Things I say that are not standard

**Walk the space**: try every value in a defined range, in order. "Walk" because
there is no cleverness in it, only coverage.

**Cold read / warm read**: a cold reader has no context from me and cannot
guess the answer from what I already told them. A warm reader knows the person
and has read something of mine before. Both find defects. Only a cold read
counts as evidence that a stranger can follow the file, because a warm reader
can fill a gap from memory without noticing they did.

**Stuck line**: the exact line where a reader stopped following, quoted in their
own words next to the fix. Not their opinion of the file, the line.