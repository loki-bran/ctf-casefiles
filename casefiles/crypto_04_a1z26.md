# crypto_04 — A1Z26 (joserico00/ctf-challenges, Cryptography/A1Z26)
Artifact: encoded.txt — "3 25 2 5 18 3 1 13 16 14 21 13 2 5 18 1 19 1 12 16 8 1 2 5 20"
Method: each number 1-26 -> letter (a=1). No brace codes in scheme, so braces inferred from flag format.
Result body: numberasalphabet
Flag: cybercamp{numberasalphabet}
Dead ends: none. One-liner.
Lesson: when a scheme can't represent { } , infer them from the known flag format instead of assuming they're missing.
