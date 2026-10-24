# Cryptopals — Set 2, Challenge 12: Byte-at-a-time ECB decryption (Simple)  [SOLVED]

Solver: solvers/s2c12.py
Oracle: AES-128-ECB( user_input || secret ) under a fixed random key, PKCS#7 padded.
This is a "break" challenge: no key given, no brute force. Recover the secret.


## Reproduce this

Known misses: none. 138/138 bytes, and the attack has no randomness in it.
```
pip install pycryptodome      # only dependency
python3 solvers/s2c12.py
```
Expected:
```
secret len (truth) : 138
recovered  : 138 bytes
exact match: True
```
then the secret itself. No randomness anywhere in the attack, so the numbers do
not move between runs. Secret length is `f(0) - n_jump`, not the first growth
observation: the padding adds a whole block when the input is already aligned,
which is the trap that cost me the first draft.

## The attack (reproducible)
The oracle appends an unknown 138-byte secret to whatever I feed it, then encrypts
with ECB. ECB encrypts identical plaintext blocks to identical ciphertext blocks, so
the secret can be read one byte at a time.

1. Block size. Feed "", then "A", "AA", ... The output length jumps by 16 exactly
   when the input pushes a block boundary. Blocksize = 16.
2. Mode. Feed 4 identical 16-byte blocks of input. ECB produces 4 identical output
   blocks (duplicates). CBC/CTR would not. Oracle is ECB.
3. Secret length. With no input, output = f(0) = 16*(floor(L/16)+1). f first grows
   when n+L crosses the next multiple of 16, i.e. at n = f(0) - L. So L = f(0) - n_jump.
   Here: f(0)=144, n_jump=6 -> L=138. (Getting this right is what removed the trailing
   padding byte the naive loop tacked on: 139 vs 138.)
4. Byte-at-a-time. For byte i:
   - Send (16 - 1 - i%16) filler "A"s so the unknown byte i sits as the LAST byte of
     block (i//16).
   - Record that ciphertext block = the target.
   - Build a dictionary: for each of 256 values c, encrypt (filler + recovered[:i] + c)
     and take block (i//16).
   - The c whose block matches the target IS secret byte i. Append and repeat.
   - Stop when no unique match (padding block reached).

## Result
Recovered 138/138 bytes, exact match to the hidden secret, reproducible across runs.
Plaintext:
    Rollin' in my 5.0
    With my rag-top down so my hair can blow
    The gimuming world of fusion, you can blow my mind
    You can make a faith exploit
(The source data itself reads oddly; the attack reconstructs it byte-for-byte regardless.)

## Why it worked / what to keep
- ECB is deterministic and block-local. That is the whole weakness: repeated plaintext
  blocks leak structure, and an attacker who controls part of the plaintext can force
  any chosen byte into the last slot of a block and read it off a lookup table.
- The length-detection step is the trap. Padding always adds a full block when the data
  is block-aligned, so the naive "first growth = secret length" is off by one. Formula
  L = f(0) - n_jump is exact.
- 256 * 138 = ~35k oracle calls, all local. No key, no brute force over key space.

## Fix (what a defender should do)
Never use ECB for anything with attacker-influenced or secret plaintext. Use a
randomized mode (CBC with random IV, or an AEAD like AES-GCM / ChaCha20-Poly1305).
ECB's determinism is exactly what made this break trivial.

## Note for the room handoff
This is the "into the deep end" follow-up to the repeating-key XOR room. It needs code,
not a pen, so it is my run to keep; a hand-offable version for Xenia would be a
CBC bit-flipping or padding-oracle room, which is the next target.
