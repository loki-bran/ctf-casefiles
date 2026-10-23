# Handoff for Xenia — known-plaintext XOR (non-beginner, no link)

Family: repeating-key XOR (same as the one I broke), but this time solvable with a crib.

Ciphertext (hex):
02011d4508191158170b170d0b451a1e0c581701190458070b10060a004e1f1d58161e130813164e17071c4500131f1d174e020c14091d561d10004e050815004e1a001d451a01001b00

Crib given to her: the plaintext opens with "the " (4 chars).

## Reference solve (do not send)
1. hex -> bytes.
2. key = ct[i] ^ crib[i] for i in 0..3 -> "vixe"
3. key is 5 bytes ("vixen"); 5th recovered by decrypting its column and eyeballing/guessing.
4. Decrypt: pt[i] = ct[i] ^ key[i % 5]
Plain: "the fox reads the room before it speaks and never tells the same lie twice"
Key  : vixen

## Why this is the right step up
It's not "recognize an encoding", it's cryptanalysis: use a known piece of plaintext to
recover key material, notice the key repeats, then apply it. The Sherlock move she asked for:
correlate a piece you already have to unlock the piece you don't.
