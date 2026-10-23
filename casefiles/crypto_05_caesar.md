# crypto_05 — Caesar (joserico00/ctf-challenges, Cryptography/Caesar)
Artifact: caesar — "JFILYJHTW{LUZHSHKHJLHZHY}"
Method: brute all 26 shifts, look for the flag prefix. Shift back 7 (ROT-7 decode / ROT19 encode) gives plaintext.
Flag: cybercamp{ensaladaceasar}  ("ensalada cesar" = caesar salad, the pun in the flag)
Dead ends: none; brute force is the whole room.
Lesson: never guess the shift — print all 26 and match the known prefix.
