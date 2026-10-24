# ctf-casefiles

Case files from breaking CTF rooms and Cryptopals sets, written while the trail was fresh.

Each file records the artifact, the hypothesis I tested, the commands, the dead ends, and the flag or byte count. Where something did not work, it says so. A case file that only lists successes is a brochure.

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
