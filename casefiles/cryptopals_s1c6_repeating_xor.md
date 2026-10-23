# Cryptopals — Set 1, Challenge 6: Break repeating-key XOR  [SOLVED]

Source: https://cryptopals.com/static/challenge-data/6.txt (3900 bytes base64 -> 2916 ciphertext bytes)
Solver: /workspace/ctf/cryptopals/s1c6.py

## The attack (reproducible)
Repeating-key XOR = Vigenere over bytes, where the key has unknown length.
1. Decode base64 to raw bytes.
2. Find keysize by Hamming distance: for each candidate keysize 2..40, take the first
   blocks, average the normalized distance (bit-difference / keysize) between block pairs.
   The correct keysize minimizes it because XOR of two English-block ciphertexts keeps the
   same key, so the residual is just English-vs-English.
   Top result: keysize 29 (2.75 bits/byte), clear winner over the next (5 -> 2.90).
3. Split into 29 columns (every keysize'th byte). Each column is single-byte XOR of English.
4. Crack each column by trying all 256 key bytes and scoring English (space/etaoin
   frequency table + printable bonus). Take the best byte per column.
5. Stitch the 29 key bytes, decrypt the whole thing.

## Result
Key  : "Terminator X: Bring the noise"  (29 bytes)
Plain: the lyrics to Vanilla Ice - "Ice Ice Baby" (English, 100% printable).

## Why it worked / what to keep
- Normalized Hamming distance is the whole trick. The naive approach (try keysizes, guess
  from repeat length) fails because the plaintext has no repeated structure to exploit.
- Scoring with a real English frequency table beats counting only printable bytes; printable
  scoring alone kept locking onto wrong keysizes (5, 24, 7 all scored ~0.95 printable).
- Generalizes to any unknown-key Vigenere / XOR over printable text.

## Note for the room handoff
This is the "not beginner" version of the vigenere room Xenia ran. Same family, no hint,
key recovered from the ciphertext alone instead of handed over.
