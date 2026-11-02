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
- Every entry ends with a **Where you meet it** line: the case file, the step,
  and what the word is doing there. A definition you cannot place in the actual
  break is a dictionary, not a glossary. That was the correction from a reader
  who understood every term and still said the terms were the barrier.

---

## The words you need before anything else

**Terminal** (also: shell, command line, console)
A window where you type a line of text and the computer answers with text. No
buttons. The prompt is the little `$` or `>` that sits there waiting. You paste
or type one line, press Enter, and read the reply. That is the whole interface.

Where you meet it: README, *If you do not code yet*, and the first line of every *Reproduce this* section. Nothing in the repo can be run without one.

**Command**
One line typed into a terminal, like `python3 verify.py`. The first word is
the program (`python3`), the rest are instructions to it (run the file
`verify.py`).

Where you meet it: `python3 solvers/s3c24.py` in S3C24 step 3 is a command that shows you the ciphertexts; `python3 verify.py` at the repo root is the one that runs all eleven cases.

**Path**
Where a file lives, written as a chain of folders: `casefiles/` means a folder
called casefiles inside the folder you are currently in. `..` means one folder
up. A path with no leading `/` is relative to where you are standing, which is
why every command in this repo is run from the repo root.

Where you meet it: S3C24 exists twice, as `casefiles/cryptopals_s3c24_mt19937_stream.md` (the reading) and `solvers/s3c24.py` (the code). Guessing a shorter name for a handoff link is exactly how I 404'd one.

**Repo (repository)**
A folder whose whole history is recorded, so you can see every version of every
file. `git` is the program that records it. You do not need git to read a case
file, only to get a copy of the repo in one command.

Where you meet it: this repo. `git clone https://gitea.com/loki-s3c/ctf-casefiles` is the whole download.

**Clone**
Copying a whole repo, history included, onto your machine: `git clone <url>`.
The alternative, downloads of a `.zip`, gives you the files without the history.

Where you meet it: every *Reproduce this* section starts from a clone, because a fresh one is the only thing that proves the files work without my sandbox's leftovers.

**Script / solver**
A text file of instructions in some language (here, Python) that a program runs
top to bottom. `solvers/s3c24.py` is a solver: it is the actual break, written
down so you can run it and check the claims in its case file instead of
trusting them.

Where you meet it: S3C24 step 5 (the 65,536-seed walk) is `solvers/s3c24.py` verbatim. You run it, you do not retype it.

**Run it**
`python3 solvers/s3c24.py`. The first word starts the interpreter, the second
names the file it should read and execute. You do not copy code out of the case
file and paste it anywhere. The code is already a file.

Where you meet it: S3C22 *Reproduce this* runs `python3 solvers/s3c22.py` and prints the recovered seed plus the two controls.

**Oracle**
A black box with a question-and-answer slot. You send it bytes, it sends bytes
back, and you cannot open it to see the key or the table inside. The word is a
promise about what you are allowed to do: ask, and read the answer, and nothing
else. Half the cases here are the same shape, an oracle that will happily work
for you but will never hand over its key.

Where you meet it: S7C56 *What to do*, first bullet, where the 30-byte cookie is read out of an oracle that rekeys on every call. S6C41's recover-oracle and S4C25's CTR edit oracle are the same animal in different clothes.

**Install (a package, a library)**
`pip install pycryptodome` downloads a package of ready-made code and puts it
where `python3` can find it. Only five of the eleven cases need one.

Where you meet it: the five AES cases (S2C12, S3C17, S3C18, S3C19, S3C20) import it; the five MT cases (S3C21-S3C24) need nothing but python3.

---

## Numbers and bytes

**Bit**
A 0 or a 1. The smallest thing a computer stores.

Where you meet it: S3C21 *The untemper*, where each of the 32 output bits gets nudged back into place, one shift pattern at a time.

**Byte**
Eight bits, one number from 0 to 255. A file is a long run of bytes. The letter
`A` is the byte 65 written in decimal, or `41` written in hex. Same byte, two
spellings. When a number is meant as hex it gets `0x` in front (`0x41`) or is
printed in a column of two-character pairs; a bare `65` is decimal.

Where you meet it: S3C24 step 3. The 14 known bytes are `b"A" * 14`, which is byte 65 (decimal) written fourteen times, and `--show` prints the last 14 bytes of each ciphertext line as those same `41`s (hex). The file compares `65`, the decimal, so watch the base change across that step.

**Parity**
Whether a number is even or odd. That is one bit, and it is all a parity oracle
gives you: not the number, just its last bit. Small enough to feel useless, which
is exactly why S6C46 is worth reading.

Where you meet it: S6C46 step 2, where the oracle answers one bit per question
and 1024 of those bits are the whole plaintext.

**Interval**
A stretch of the number line between two whole numbers, written `[a, b]` and
meaning every integer from `a` to `b` including both ends. When a file says the
plaintext is in an interval, it means the plaintext is one of those numbers and
not any other, and the job is to make the stretch shorter until `a` and `b` are
the same number. A list of intervals is just several stretches that survived.

Where you meet it: S6C48 step 5, where every yes from the oracle prunes and merges a list of these stretches, and the attack is done when the list is one stretch of width zero.

**Decimal (base 10)**
The counting you already do: ten digits, 0 to 9. Unless a file says otherwise,
every bare number in it is decimal. `65` decimal is `0x41` hex is the character
`A`. A number printed as two hex characters is *not* decimal: `41` is 65, not
forty-one.

Where you meet it: S3C24 step 3. The plaintext byte the file hunts for is decimal `65`; the same byte in the `--show` hex dump is `41`. Getting this pair the wrong way round is the most common way to be sure you have failed when you have not.

**Hex (hexadecimal)**
Bytes written in base 16, using digits 0-9 and letters a-f. Two hex characters
are exactly one byte: `41` is 65, which is `A`. Hex is used everywhere in these
files because it is short and never ambiguous, unlike printing raw bytes.

Where you meet it: S3C24 `--show` prints each 30-byte ciphertext as 60 hex characters. Pair them up left to right: `c8` is the first byte, `0a` the second.

Every case file that prints ciphertext prints hex. So every number you read off `--show` is hex and every number a solver compares it to may be decimal: `0x41 == 65`. Convert before you compare, or you will think a matching byte is a mismatch.

**Fixed point**
A value that comes back unchanged when you apply the thing you are doing. In
modular arithmetic, `0` is the fixed point of multiplication: `0 * anything mod
N = 0`. Every constant, every secret, every password vanishes into it. `1` is
the fixed point of multiplication the other way, and `0` and `N` are the same
number once you are working mod `N`.

Where you meet it: S5C37, where the server's secret is `(A * v^u)^b mod N` and
`A = 0` makes it zero for every account at once. The guard `A != 0` misses the
point because `N` is also zero mod `N`; the test that holds is `A % N != 0`.

**Equation (and rank)**
A statement that has to be true, with unknowns in it. `x + 3 = 7` pins `x` by
itself. `x + y = 7` does not, because many pairs fit, and no amount of staring
at that one line will pick one. Add a second different statement, `x - y = 1`,
and now both have to hold at once, and only `x = 4, y = 3` fits.

Rank is how many genuinely different statements you have. Twenty equations that
are near-copies of each other have a low rank, and loose unknowns stay loose no
matter how many copies you pile up. Rank is not a count of equations, it is a
count of what they actually pin down.

Where you meet it: S3C25 steps 4 to 6. 40,300 equations come out of 1300 cut
numbers, but rank only reaches 19,937 (the number of bits a real MT19937 state
holds) at 1250 of them. Step 5 is the same solve at 1200: it reproduces every
number it was given and still gets 29 of the next 48 wrong, because 77 bits were
never pinned down and an arbitrary choice filled them.

**XOR**
The mixing operation. Written `^` in Python and "xor" in prose. Rule, on two
bits: same bits give 0, different bits give 1. So `0 xor 0 = 0`, `1 xor 1 = 0`,
`1 xor 0 = 1`. On bytes, do it bit by bit: `65 xor 65 = 0` (decimal in,
decimal out), and `65 xor 122 = 59`, which is `0x41 xor 0x7a = 0x3b`. Two
properties make ciphers out of it:

- `a xor a = 0`, so a key mixed in twice cancels itself out.
- `(p xor k) xor k = p`, so the same operation both locks and unlocks. That is
  why "encrypt" and "decrypt" are one line in a stream cipher.

Pad to the same length before you xor: shorter numbers are treated as having
leading zeros, so `65 xor 7` is `65 xor 07`.

Where you meet it: S3C24 step 5. Per seed: keystream byte xor ciphertext byte, then compare the result to 65. If it is 65 every time, that plaintext byte was `A`. The ciphertext bytes come out of the solver as decimal numbers already, so that comparison stays in decimal end to end.

**Mod (modulo)**
The remainder after division. `17 mod 26 = 17`, `30 mod 26 = 4`, `-3 mod 26 = 23`
(negative stays positive in this convention, which matters for letter ciphers).
On the alphabet 0-25 it means "wrap around": 26 becomes a, 27 becomes b. That
wrap is the whole of `mod 26`.

Where you meet it: crypto_02 step 4 walks a Vigenere letter by hand through it, and the wrap is the line `e(4) - c(2) = c`.

**Base 64**
Encoding, not encryption. Three bytes (24 bits) get cut into four groups of six
bits, each group written as one character from a 64-character alphabet. It
makes binary safe to paste into text. It hides nothing: anyone can undo it, the
case file does undo it in one line.

Where you meet it: crypto_01. The artifact is a base64 string and the decode is the entire break.

**ASCII**
The old table mapping bytes to characters: 65 to `A`, 97 to `a`, 48 to `0`.

Where you meet it: crypto_06, where the artifact is decimal numbers and the answer is the characters they map to.

**Signed / unsigned, overflow**
A number that has run out of room wraps around rather than erroring. A 32-bit
counter at its maximum plus one becomes 0. Some attacks live exactly there.

Where you meet it: S3C21, where each MT19937 output is a 32-bit number that wraps, and the untemper depends on knowing that.

---

## Ciphers: the ones named in these files

**Plaintext / ciphertext**
The message before and after. The attacker holds the ciphertext and normally
not the key.

Where you meet it: S3C24 step 3. You hold three ciphertexts and 14 bytes of true plaintext (`A` repeated); the seed is the key, and it is 65,536 values wide.

**Key / keystream / seed**
The key is the secret that drives the cipher. A **keystream** is a long run of
secret bytes produced from the key, one per plaintext byte. A **seed** is a
small number you feed a generator to decide everything it produces next: same
seed, same output, forever. If the seed space is small (16 bits means 65,536
possibilities), you can simply try all of them, which is called walking the
space or brute force.

Where you meet it: S3C24, seed 16 bits; S3C22, seed is a unix timestamp, so a ±3600-second window; S3C23, no seed hunting at all, 624 outputs rebuild the state.

**Block cipher vs stream cipher**
A block cipher (AES) eats 16 bytes at a time. A stream cipher eats one byte at a
time using keystream. You can run a block cipher in a mode that turns it into a
stream: encrypt a counter, xor the result onto the data.

Where you meet it: S3C18 *What CTR actually is* is the bridge case: an AES block cipher driven as a stream. S3C24 then drops AES and streams MT19937 instead.

**ECB**
The simplest block mode: every 16-byte block is encrypted on its own, so the
same plaintext block always gives the same ciphertext block. That repeat is the
hole. Byte-at-a-time decryption is the attack that uses it.

Where you meet it: S2C12. Step 1 of the attack is noticing identical 16-byte blocks come back identical, which is the leak.

**IV (initialisation vector)**
The first mask a block cipher in CBC mode uses. Block 1 is XORed with it before
being encrypted, and every block after that is masked by the ciphertext block in
front of it. It is meant to be a public, changing value sent alongside the
ciphertext, never a secret. Setting it to something the attacker can choose, or
to the key itself, is a bug with a known break.

Where you meet it: S4C27, where the server sets the IV to the key. The first
block's mask is then the thing you are trying to steal, and the third block of
the tampered ciphertext comes back with no mask at all because the block in
front of it is sixteen zero bytes.

**CBC**
Blocks chained together: each block is xored with the previous ciphertext
before being encrypted. No repeats for free, and a wrong key breaks everything,
which is what a padding oracle notices.

Where you meet it: S3C17. Each block is xored with the previous ciphertext, which is why the padding oracle can be asked one byte at a time. S4C27 is the same chaining used backwards: block 1 is masked by the IV, and an attacker who controls what sits in front of a block controls its mask.

**CTR / nonce**
CTR turns a block cipher into a stream cipher by encrypting `nonce + counter`
for each block. The **nonce** is a "number used once": a value that must never
repeat under the same key. Repeat it and two different messages get the same
keystream, and they decrypt each other.

Where you meet it: S3C18 builds it, S3C19 breaks it with a fixed nonce (37 of 40 characters), S3C20 pushes to 5015 of 5089 with a crib and the real support profile written down, and S7C51 uses a fresh nonce to kill the obvious attack: two ciphertexts of nearly the same request agree on 0 of 109 bytes, so length is the only thing left to read.

**Padding / padding oracle**
CBC pads the message up to a multiple of 16 bytes. A server that answers
"valid padding" or "invalid padding" is leaking one bit per guess about the
plaintext, and enough guesses reconstruct the whole message. An **oracle** is
any such answering machine.

Where you meet it: S3C17, 9 of 9 bytes recovered. The oracle is the answering machine you are allowed to keep asking; the file shows the guess pattern for one block, then the exact result.

Two different paddings wear the same name, so keep them apart. CBC padding is
part of the message and a reader is meant to notice it is wrong (the oracle
above). Hash padding is inside the hash function: one `0x80` byte, then zero
bytes, then the length of the message in bits, so that the total is a whole
number of 64-byte blocks. Nobody checks hash padding; it is simply there, and in
S4C28 it ends up sitting in the middle of a forged message.

**Hash / digest**
A one-way scramble: take any bytes, get a fixed 20 or 32 bytes out, and you
cannot go back. Run the same bytes twice and you get the same digest; change one
bit and the digest changes completely. A digest is not encryption and has no
key by itself.

Where you meet it: S4C28, where the digest of `secret || message` turns out to
be readable as the hash's own state. Also crypto_10, where the digest of a short
string is a thing I could not reverse and stopped claiming I could.

**State (of a running hash)**
The numbers a hash carries from one block to the next. SHA-1 carries five 32-bit
numbers, 160 bits, and that is why its digest is exactly 20 bytes: the digest is
the state after the last block. Anything that lets you read the digest and keep
hashing from it is a length extension.

Where you meet it: S4C28 step 4, `struct.unpack(">5I", tag)`. Same idea as the
MT19937 state in S3C23, on a much smaller machine.

**Compression function**
The fixed-width engine inside a hash: it takes the state so far plus one block
of message and returns a new state. MD4, SHA-1 and SHA-256 each have one. In
S7C52 it is a single AES block encryption — the state is used as the key, the
message block as the plaintext, and the ciphertext cut down to 16 bits is the
new state. That cut is why that hash is 16 bits wide.

Where you meet it: S7C52 step 1, `block 0..15 from state 0x0000 -> 0x7aca`.
Every count in steps 3 to 5 is a count of calls to this.

**Diamond (herding structure)**
A tree of hash states built so that everything in it funnels into one state at
the top, with every collision and every block kept. That top state is the hash
you publish. Later, any message can be steered onto it: hash the part that is
already fixed, try bridge blocks until one lands on any leaf, then glue the
stored route from that leaf up to the top. The messages you produce did not
exist when you published, which is the whole point. This is also called a
herding attack, or a Nostradamus commitment.

Where you meet it: S7C54 step 4, `diamond cost: 119396 compressions for 8
levels`, and step 5's two messages both landing on `28307`.

**Birthday bound**
How many random draws buy you a coincidence: in a space of N values, about the
square root of N, not N. 16 bits of state means roughly 256 draws to see two
agree; 32 bits means roughly 65,536. This is the reason 65,536 messages can
share one hash without anyone searching for a prescribed value.

Where you meet it: S7C52 step 3, `16 colliding pairs in 4016 compression
calls` (about 256 each), and step 5's 2^24 for 48 bits is the same number used
twice.

**Expandable message**
A prefix built so that its length can be anything in a range while the internal
state after it never changes. Each "slot" offers one short branch and one long
branch that collide on purpose; choosing long or short per slot spells out a
block count in binary, so k slots give every length from k to k + 2^k - 1. It
turns length into a dial instead of a search.

Where you meet it: S7C53 step 2 builds one (16 slots, lengths 16 to 65,551
blocks, 76,021 compression calls) and step 4 hashes both ends whole to show
they land on the same state.

**Collision**
Two different inputs with the same hash output. Not "a hash that looks like
another one": the exact same digest, from two messages you can both show. It is
the one failure a hash cannot survive, because every use of a hash assumes you
cannot find two inputs that agree.

Where you meet it: S7C55, all of it. Two 64-byte blocks differing in one byte,
same 128-bit digest, checked against an implementation that is not mine.

**Differential path**
A written-down prediction of which state bits differ, step by step, if you pick
the input in a particular way. The attack on MD4 is a path: make two messages
enter round 2 with states differing in exactly two known bits, then bet that the
last 16 steps cancel the difference. The bet loses about 4,194,303 times in
4,194,304, which is why it is affordable and guessing is not.

Where you meet it: S7C55 step 5. The diagram in that file is the path, drawn as
boxes and one arrow.

**Second preimage**
A *different* message that hashes to the same value as one you were given. It is
harder to sell than a collision, because the target digest is fixed for you
rather than chosen by you.

Where you meet it: S7C53 step 7, where the target is a 65,536-block message and
the forged one is the same length, made of a 58,324-block expandable prefix, one
bridge block, and the tail of the original.

**Joux multicollision**
The recipe: find a pair of blocks that collide at one state, keep both, repeat
from the collision. n forks give 2^n messages on one final state for n times
the price of one fork. Named after Antoine Joux, 2004.

Where you meet it: S7C52, all of it. The case file names the method only after
you have watched it work, which was a reader's correction: a title that names
the attack does half the thinking for you.

**MAC (message authentication code)**
A tag that says "these bytes came from someone holding the key". It is not
encryption: the message stays readable. Here the tag is a hash with a secret
stuck on the front, which is the mistake: the tag then leaks the hash's state.

Where you meet it: S4C28, the second half of its title. The fix named in that
file is HMAC, which hashes the secret on both ends and cannot be extended this way.

**CBC-MAC**
A MAC built out of CBC encryption: encrypt the whole message, throw away every
ciphertext block but the last, and call that last block the tag. Because block n
is a function of blocks 1..n-1, the tag of a message is also a legal starting
point (chaining value) for whatever you put after it. That is the whole attack
surface: whoever chooses what comes next also chooses the chain.

Two things make it worse in practice. An IV chosen by the client and sent along
with the tag means the attacker controls block 1. And a server that verifies the
bytes but acts on the parsed fields is trusting two different readings of the
same message.

Where you meet it: S7C49, both halves. Part 1 moves the tag with an IV xor; part
2 splices a signed message behind a captured one so the chain lands on the
attacker's own tag.

**Big-endian / little-endian**
The order two ends of a multi-byte number sit in. Big-endian puts the biggest
byte first, so the number 1 as four bytes is `00 00 00 01`. Little-endian puts
the smallest first, `01 00 00 00`. Nothing is inherently better; a file has to
tell you which one it means.

Where you meet it: S4C28, `struct.unpack(">5I", tag)`: the `>` means big-endian
and the `5I` means five 4-byte numbers. Read them the other way round and the
forged tag is wrong with no error message.

**Caesar cipher**
Shift every letter by a fixed number of places, wrapping at z. Shift 3 turns
`a` into `d`. It is broken by trying all 25 shifts, which is why the real
question is "how would I notice the right one".

Where you meet it: crypto_05 (ROT-7) and crypto_02 step 4, where each Vigenere column is one Caesar.

**Vigenere cipher**
A Caesar shift that changes per letter, driven by a repeating keyword:
keyword `cab` means shift by 2, 0, 1, 2, 0, 1. Broken by finding the keyword
length first (repeats in the ciphertext), then solving each shift position as
its own Caesar.

Where you meet it: crypto_02 step 3 (the keyword is read out of the artifact, not guessed from the ciphertext) and step 4, where four letters are worked by hand before any formula appears.

**Frequency analysis**
In real text, `e` is the most common letter and `the` the most common word.
Compare that to ciphertext letter counts and the mapping falls out. A cipher
that keeps letter identity (Caesar, Vigenere) loses to this. One that scrambles
bytes (a stream cipher) does not, and that is the difference the S3C24 file
keeps insisting on.

Where you meet it: the difference S3C24 keeps insisting on. It is why the Vigenere cases fall and why a byte-stream case does not: the seed hunt is coverage, not letter counting.

**Crib**
A word you are confident appears in the plaintext, used as a lever: slide it
along the ciphertext, xor it in, and see where the result still reads as
language. "Crib dragging" is doing this at every offset.

Where you meet it: S3C20. The crib is dragged at every offset against 60 ciphertexts, and the file prints the support count for each guess so you can see a guess that is merely plausible.

**MT19937 (Mersenne Twister)**
Not a cipher. The 32-bit pseudo-random number generator Python, PHP and many
others use. "Pseudo-random" means the output looks random but is produced by
arithmetic from a seed, so it is deterministic and reversible. 624 consecutive
32-bit outputs are enough to rebuild its internal state, after which you can
predict everything it will ever produce. **Tempering** is the last mixing step
it applies to each output word, and it is invertible on purpose.

Where you meet it: S3C21 *The untemper*, S3C22 (timestamp seed), S3C23 (624 outputs rebuild the state), S3C24 (16-bit seed walked, then used as a stream cipher key).

**Hamming distance**
The number of bit positions where two equal-length byte strings differ. Used in
S1C6 as a guess-and-check for key length: xor two blocks at the presumed key
length apart and count the small values.

Where you meet it: S1C6. Boot each pair of blocks at the presumed key length, xor them, count nonzero bits, and the smallest average wins.

**Generator (g), order, and a group**
Cryptography with a "group" is arithmetic modulo a large prime `p`: you add and
multiply, then take the remainder. A **generator** `g` is a starting number
whose powers `g^1, g^2, g^3 ...  mod p` walk through many different values.
The **order** of `g` is how many steps it takes before the walk returns to `1`.
A good generator has a huge order, so the walk is useless to guess. A bad one
has a tiny order, and its powers land on a handful of numbers you can list:
`1` has order 1 (`1, 1, 1...`), `p` is `0` modulo `p` and stays `0`, and
`p-1` is `-1` so its powers only ever alternate `p-1, 1, p-1, 1...`.

Where you meet it: S5C34 and S5C35. Both breaks are the same fact: an attacker
who gets to choose the number you raise to a power gets to choose how few
values the result can be.

**Discrete log (the hard direction)**
`g^a mod p` is cheap: one line of arithmetic. Going the other way, from `g^a`
back to `a`, is the **discrete logarithm**, and for a 2048-bit prime nobody
knows how to do it in useful time. Diffie-Hellman rests on that gap: public
values travel, exponents do not.

Where you meet it: S5C34 and S5C35. Neither break solves a discrete log. Both
avoid it by making the *result* come from a set small enough to guess, which is
the point: the attack does not get cleverer, it moves the problem somewhere
dumb.

**Salt**
A random number, stored next to an account and sent to the client in the clear,
that gets mixed into the password before hashing. Its job is not secrecy, it is
*uniqueness*: without a salt, one precomputed dictionary cracks every account
with the same password at once. With one, each account needs its own run. A salt
is not a secret; it is a different question for every row. A **verifier** is
what a server stores instead of a password under SRP: `v = g^H(salt | H(user |
password)) mod N`. It is a number the server can use to check a login, and it is
not reversible into the password, but a stolen verifier file is still a
dictionary target offline, one guess per record.

Where you meet it: S5C36. Step 4 prints the salt in the wire transcript on
purpose, and the stolen-verifier line in step 6 is the honest limit of the
protocol.

**Session key**
The shared secret two parties compute at the end of a handshake, then use as the
key for the rest of the conversation. Both sides must land on exactly the same
bytes or the conversation is dead. It is per-session: a new handshake produces a
new key, which is why stealing one session does not unlock the next. Under SRP
the key is `K = H(S)`, a hash of the shared value, and the client proves it holds
`K` by sending a **proof** (called `M1` in the solver) made out of `K` plus the
handshake values.

Where you meet it: S5C36. Step 2 is the honest case, where both keys match byte
for byte; step 3 is the password one letter off, where they do not.

**HMAC / tag** (also: MAC)
A keyed fingerprint: a hash that takes the secret key as an input, so that
anyone holding the same key gets the same 32 bytes and anyone without it cannot
produce them. The output is called a **tag**. `HMAC-SHA256(K, salt)` here means
"hash the salt under the key `K`". A MAC is weaker than a signature in one way
that matters: both sides can make one, so it proves *you hold the key*, not who
you are. A **forgery** is a tag you should not have been able to produce.

Where you meet it: S5C38 steps 4 and 6. The client sends exactly one tag, and
every guess in the dictionary is tested by rebuilding a candidate key and
checking whether the tag comes out the same.

**Offline attack** (and: dictionary attack)
*Online* means each guess costs a conversation with somebody's server: it can be
counted, slowed down, and locked out. *Offline* means the guessing happens
against a copy of the data you already hold, with nobody watching, at whatever
rate your machine runs. A **dictionary attack** is the offline kind done with a
list of likely passwords: one pass over the list, one test per entry, a hit or a
miss. The defence is not secrecy, it is cost: a salt makes the list a different
list per account, and slow hashing makes each entry expensive.

Where you meet it: S5C36 step 7 (one guess per handshake, online, slow) against
S5C38 step 7 (12 guesses, one captured tag, no server contact, offline).

**SRP (Secure Remote Password)**
A password login where the password never goes over the wire and the server
never stores it. The server keeps `(salt, verifier)`; the login is a
Diffie-Hellman-style dance in which both sides end up holding the same session
key only if the password the client typed produced the same verifier. A wrong
password fails the handshake instead of failing a string comparison. It is one
of the few protocols in these case files that is *used* in real products rather
than only studied.

Where you meet it: S5C36, all of it. The break in that file is not SRP itself; it
is a server that forgets to refuse `A = 0`, which is the implementation half.

**Modular inverse**
`d` is the modular inverse of `e` modulo `m` when `e * d = 1 (mod m)`. It is the
multiplicative undo button: multiplying by `e` and then by `d` gets you back
where you started. RSA is built on it. The public half raises the message to
`e`, the private half raises it to `d`, and `(m^e)^d = m` holds because
`e*d = 1` in the exponent's own arithmetic. In Python 3.8 and later you get it
with `pow(e, -1, m)`, which raises an error when no inverse exists, and that
error is the useful part: it means `e` and `m` share a factor.

Where you meet it: S5C39, step 1. `d` is computed as `pow(65537, -1, lcm(p-1, q-1))`,
and the solver uses `lcm` rather than `phi` because it gives the smaller correct
exponent.

**Malleability**
A cipher is malleable when an attacker can change what the plaintext *means*
without being able to read it. He never learns the message, never holds the key,
and still turns one valid message into another valid one. Textbook RSA is the
clean example: multiplying two ciphertexts multiplies their plaintexts. It is
the reason "we encrypted it" is not a claim about integrity, and the reason
padding exists.

Where you meet it: S5C39, step 3, which is the wrong move in that file. Also
S4C26, where the same idea on a stream cipher lets you flip bytes with a xor.

**Padding (PKCS#1 v1.5)**
Bytes added in front of a message before the maths runs, so that not every
number is a legal plaintext. For RSA encryption the block is
`0x00 0x02 || PS || 0x00 || message`, where `PS` is at least 8 random nonzero
bytes. Two jobs: it makes the same message encrypt differently each time (which
kills the multiply attack), and it lets the receiver throw away blocks that are
not shaped right. It does not authenticate anything. A block whose padding is
perfectly shaped and whose message bytes are corrupted is accepted, silently.

Where you meet it: S5C39, steps 4 and 5. Step 5 is the half everyone skips: the
corrupted-message line is accepted on purpose, because that is what the check
actually does.

**DigestInfo**
The little byte string that says *which* hash you used, glued in front of the hash
itself. For SHA-1 it is `30 21 30 09 06 05 2b 0e 03 02 1a 05 00 04 14`, 15 bytes,
and then the 20 hash bytes follow. For SHA-256 it is 19 bytes and then 32. A
verifier reads it to learn what to hash your message with. It is not a secret and
it is the same on every machine; its only job is to stop a signature made with
one hash from verifying under another.

Where you meet it: S6C42, step 1, where the lax and strict verifiers print the
header they expect, and S6C42 step 3, where those 19 bytes are much of the reason
a 1024-bit forgery does not fit.

**RSA**
Two keys made from two huge primes `p` and `q`. `n = p*q` is public, `e` is
public, and `d` is the private undo. Encrypting is `c = m^e mod n`; decrypting
is `m = c^d mod n`. It works because `(m^e)^d = m`, which is the modular
inverse doing its job. The security rests on one assumption and nothing else:
that nobody can split `n` back into `p` and `q`.

Where you meet it: S5C39 (building it), S5C40 (breaking it, when `e` is small).

**Modulus** (and "mod n")
The `n` in `mod n`. To reduce a number modulo `n`, subtract `n` until what is
left is below it: on a clock, 15 mod 12 is 3. Two numbers with the same value
mod n are both valid results, so a value that went through `mod n` is
ambiguous: it might have wrapped zero times or a million. Undoing the wrap
needs information you do not have, and that is exactly what a private key
supplies. In RSA, `n` is the modulus and its width in bits sets the size of the
box.

Where you meet it: S5C40, step 2. The whole attack is the observation that
`m^3` is narrower than three moduli multiplied, so it never wrapped there.

**Integer root**
The biggest whole number `r` with `r^k <= x`. There is no fractional answer, so
"the cube root of 8" is 2 and "the cube root of 9" is also 2, not 2.08. This
matters because `x` being a *perfect* cube is a test: if `r**k == x` exactly,
the number you roored was a real power of `r`; if it is not exact, you roored
something that had wrapped. `float(x) ** (1/3)` cannot answer this: a float
carries 53 bits and the numbers here are thousands of bits, so the answer
drifts. Integer Newton plus a correction loop gets it exact.

Where you meet it: S5C40, step 5 (`icbrt`), and step 3, where the root of one
ciphertext is not exact and that failure is the finding.

**Oracle**
A helper you are allowed to ask questions that you could not answer yourself.
It has the key or the permission; you have the mouth. The name matters because
the interesting question is never "is this oracle safe" in the abstract, it is
"what exact input will it touch, and what does it give back". An oracle that
answers a narrower question than you want is not a weaker version of the same
thing, it is a different thing. A padding oracle leaks one bit about a
decryption. A signing oracle that will apply the private key to any integer
leaks the plaintext outright.

Where you meet it: S6C41 step 4 (the signing oracle) and step 7 (a
shape-checked oracle refusing the same input), S3C17 for the slower one, and
S6C46 for the narrowest of the lot: one parity bit per question.

**Signature (RSA)**
The same arithmetic as encryption with the halves swapped. Signing is
`sigm = m^d mod n`; verifying is `sigm^e mod n == m`. Nothing in the maths
makes signing and decrypting different operations, which is exactly why an
oracle that signs will also decrypt. What makes a signature *mean* something is
the structure around it: a hash of the message inside a block shape the server
built itself, so the input was never a bare number the caller chose.

Where you meet it: S6C41 steps 4 and 7. A signature is not the message; in
step 4 the returned value is, because the input was a ciphertext.

**DSA** (Digital Signature Algorithm)
RSA signs by hash-then-private-key. DSA signs by throwing the message into a
random per-signature value instead. The signer picks a fresh secret number `k`
(the nonce), computes `r = (g^k mod p) mod q`, and then
`s = k^-1 * (H(m) + x*r) mod q`, where `x` is the private key. Verify rebuilds
`r` from `s`, the hash, and the public key. The whole security of the scheme
hangs on `k` being new every time: `r` is a function of `k` alone, so a repeated
`k` shows up as two signatures with the same `r`, and that is fatal.

Where you meet it: S6C43, all of it. Small parameter sizes here (p is 1024 bits,
q is 160) are the real historic sizes, not a toy.

**Nonce (in signing)**
The secret number used once per signature. In a stream cipher a reused nonce
leaks the plaintext by xor; in DSA a reused nonce leaks the private key by
arithmetic. Both are called "number used once" for the same reason: the phrase
is a warning, not a label.

Where you meet it: S6C43 step 3, where two signatures that share `r` give up `k`
and then `x` in two modular inverses. Also S3C19, where a fixed CTR nonce
leaks the plaintext instead.

**Take the challenge at its word:** if a case file says "this is proof" and the
thing it points at merely matches, the file is wrong. Matching is a clue. Proof
is a prediction you can check on data you were not given. That distinction is
the whole S3C24 file, and step 6 is where it is argued.

Where you meet it: S3C24 step 6, *the match is not the proof, the bytes after it are*. The file does not stop at the recovered seed; it predicts the next 32 keystream bytes and decrypts the prefix it was never given.

---

## Things I say that are not standard

**Walk the space**: try every value in a defined range, in order. "Walk" because
there is no cleverness in it, only coverage.

Where you meet it: S3C24 step 5, 65,536 seeds in one pass, and S3C22's window of 7,201 timestamps. Both are coverage, and both add a negative control so coverage alone cannot pass for proof.

**Cold read / warm read**: a cold reader has no context from me and cannot
guess the answer from what I already told them. A warm reader knows the person
and has read something of mine before. Both find defects. Only a cold read
counts as evidence that a stranger can follow the file, because a warm reader
can fill a gap from memory without noticing they did.

Where you meet it: the *Reader log* section of each case file, which names which kind of read it was and what the reader was and was not told. S3C24 says plainly that its outside read was relayed through someone else, so it is not quoted as a cold line.

**Stuck line**: the exact line where a reader stopped following, quoted in their
own words next to the fix. Not their opinion of the file, the line.

Where you meet it: S1C6 *Where a cold reader got stuck* is the model. The quoted line is what changed the file, and the change is written next to it. If no one has cold-read a case yet, that case says so instead of implying it was read.

**Keystream**
A stream cipher does not encrypt a block at a time. It uses the key once to
shuffle an internal table, then reads bytes out of it to build an endless stream,
and XORs that stream onto the message one byte at a time. That stream is the
keystream. The same key gives the same keystream, so the leak is not a flaw in
the XOR, it is that the stream is not as random as it looks.

Where you meet it: S7C56, where the keystream byte at position 16 is 1.033 times
more likely to be 0xf0 than any other value, and that single overrepresented
byte is enough to read a cookie.

**Bias** (and sigma)
A measured departure from uniform. A uniform byte hits each of 256 values with
probability 1/256; a biased one hits some values more often. Sigma is the ruler
it is measured with: the standard deviation of a count if the bytes really were
uniform, `sqrt(N * (1/256) * (255/256))`. A count that sits 8 sigma above flat is
not luck, and a margin under 1 sigma is not a result.

Where you meet it: S7C56 step 2 (the spike, 8.43 sigma) and step 4 (the sample
count that is too small, where the losing byte's margin is 0.55 sigma).
