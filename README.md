# ctf-casefiles

Case files from breaking CTF rooms and Cryptopals sets, written while the trail was fresh.

Each file records the artifact, the hypothesis I tested, the commands, the dead ends, and the flag or byte count. Where something did not work, it says so. A case file that only lists successes is a brochure.

Who this is for: anyone who already knows some Python. The case files are prose and can be read cold. If you cannot run Python yet, read them and skip the code blocks; the code is evidence, not instructions. You do not need to know what any of the attacks below are called before you start. That is what the next section is for.

Every `## Reproduce this` block below was run from the repo root on 2026-10-24, and the expected output is copied from that run, not from memory. If your numbers differ from mine, the case file is wrong and I want to know.

## Run order

The six Cryptopals breaks are ordered by prerequisite, not by challenge number. Each one needs the idea from the one above it.

| # | Set.Chal | Attack | Result | Needs |
|---|---|---|---|---|
| 1 | S1C6 | repeating-key XOR, Hamming-distance keysize detection | key recovered, full plaintext | nothing |
| 2 | S2C12 | byte-at-a-time ECB decryption | 138/138 bytes exact | pycryptodome |
| 3 | S3C17 | CBC padding oracle | 9/9 blocks | pycryptodome |
| 4 | S3C18 | CTR mode implemented from scratch | 52/52 round-trip | pycryptodome |
| 5 | S3C19 | fixed-nonce CTR, keystream reuse | 37/40 lines byte-exact | nothing extra |
| 6 | S3C20 | fixed-nonce CTR on real data, crib dragging | 5015/5089 chars (98.55%) | nothing extra |

### What the attack names actually mean

Skip this if you already know them. Otherwise these are here so the table above is not a wall of jargon.

- **repeating-key XOR, Hamming-distance keysize detection**: guess how long the password is by sliding the ciphertext along itself and looking where the repeats line up.
- **byte-at-a-time ECB decryption**: the same 16-byte chunk always encrypts to the same chunk. Feed in known text so one unknown letter at a time lands in a chunk you can match. Guess, match, repeat.
- **CBC padding oracle**: the server answers one question only, "is this garbage?" That single yes/no is enough to decrypt the whole message, a byte at a time.
- **CTR mode implemented from scratch**: not an attack. Turning a block cipher into a stream cipher by encrypting a counter and XORing it onto the data.
- **fixed-nonce CTR / keystream reuse**: the key stream gets reused on every message, so the messages decrypt each other. Two secrets rubbing together.
- **crib dragging**: guess a word that must appear in the plaintext, slide it along, and see where the result still spells English. A crib is just a guess you can check.

```
pip install pycryptodome
python3 solvers/s1c6.py
```

S3C19 and S3C20 are the honest ones, and they are honest in the same way: the break works, and it stops short on the thin columns where only one or two lines still have bytes. Both files list their misses by line and byte offset. I published 37/40 and 5015/5089 instead of tuning until it looked clean.

The chain of ideas, if you read them in order: C17 is *the cipher was fine, the padding check was not*. C18 is *CTR has no padding to attack, but it is pure XOR, so it is malleable by design*. C19 is *and if the nonce repeats, the keystream repeats*. C20 is the same failure with real data and a better instrument.

## Beginner crypto rooms (joserico00/ctf-challenges)

Nine of ten rooms broken: base64, vigenere, bacon, a1z26, caesar, ascii, decimal, binary, morse.

Room 10 was a bare SHA-256 digest. I ran roughly 400 million candidates against it and did not break it. It is retired unbroken, and `crypto_10_hash_FINAL.md` says exactly that. There is no free SHA-256 reverse service; the ones that exist want a key or only handle md5.

## Forensics rooms (cerc-undip/forensic-beginner-challenges)

Three rooms, all solved: a drawn flag, `strings`, and a file whose extension disagreed with its content.

## Notes on method

- Read the artifact before dissecting it.
- Work the hint before the ciphertext.
- Reproducible or it did not happen. A break is done when a second run produces the same bytes.
- Cheap talk is not free, but the worst outcome is a confident claim with nothing behind it.

## Layout

- `casefiles/` write-ups. `solvers/` the code. `data/` the inputs (Cryptopals `6.txt`, `20.txt`, and the C19 base64 lines).
- Solvers resolve their input from `data/`, so run them from the repo root.

## Scope

Everything here is public challenge material or my own targets. No out-of-bounds work.
