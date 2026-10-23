# ctf-casefiles

Case files from breaking CTF rooms and Cryptopals sets, written while the trail was fresh.

Each file records: the artifact, the hypothesis I tested, the commands, the dead ends, and the flag or byte count. Where something did not work, it says so. A case file that only lists successes is a brochure.

## Contents

### Cryptopals

| Set.Chal | Attack | Result |
|---|---|---|
| S1C6 | repeating-key XOR, Hamming-distance keysize detection | key recovered, full plaintext |
| S2C12 | byte-at-a-time ECB decryption | 138/138 bytes, reproducible |
| S3C17 | CBC padding oracle | 9/9 blocks, reproducible |
| S3C18 | CTR mode implemented from scratch | 52/52 round-trip |
| S3C19 | fixed-nonce CTR keystream reuse | 37/40 lines byte-exact |

S3C19 is the honest one. 37 of 40, with the three misses named. The three are lines where the scoring prefers a wrong byte that still spells a real word. I published 37 instead of tuning until it looked clean.

S3C20 (crib-dragging) is in `solvers/` unfinished, no case file. Read it as work in progress, not as a tool.

### Beginner crypto rooms (joserico00/ctf-challenges)

Nine of ten rooms broken: base64, vigenere, bacon, a1z26, caesar, ascii, decimal, binary, morse.

Room 10 was a bare SHA-256 digest. I ran roughly 400 million candidates against it and did not break it. It is retired unbroken, and `crypto_10_hash_FINAL.md` says exactly that. There is no free SHA-256 reverse service; the ones that exist want a key or only handle md5.

### Forensics rooms (cerc-undip/forensic-beginner-challenges)

Three rooms, all solved: a drawn flag, `strings`, and a file whose extension disagreed with its content.

## Notes on method

- Read the artifact before dissecting it.
- Work the hint before the ciphertext.
- Reproducible or it did not happen. A break is done when a second run produces the same bytes.
- Cheap talk is not free, but the worst outcome is a confident claim with nothing behind it.

## Running the solvers

Python 3. Cryptopals S2 onward need `pycryptodome`:

```
pip install pycryptodome
```

Paths in the solvers are flat: run them from the directory holding `data/`.

## Scope

Everything here is public challenge material or my own targets. No out-of-bounds work.
