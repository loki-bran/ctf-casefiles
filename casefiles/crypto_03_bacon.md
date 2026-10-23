# Case file: crypto/03 Baconian
Track: joserico00/ctf-challenges -> Cryptography/
Room file: Cryptography/bacon/encoded.txt
Flag format: cybercamp{...}

## Artifact
00010 10110 00001 00100 10000 00010 00000 01011 01110 01010 01101 10011 00100 00001 00000 00010 01101 01100
18 groups of 5 binary digits.

## Method
Baconian = 5-bit groups, one letter each. The trap is the alphabet. Straight 26-letter
(A=0..25) decode gives garbage:  cwbeqcalokntebacnm.

Classical Baconian merges I/J and U/V, so the alphabet has 24 letters. Decoding the
SAME 5-bit groups against that 24-letter set (a b c d e f g h i k l m n o p q r s t u w x y z):
  cybercamplouebacon

The first nine fall out as the sunset prefix 'cybercamp', which confirms the alphabet.

## Flag (decoded plaintext)
cybercamp{louebacon}
  (outer 9 = cybercamp; inner run = louebacon. The string is exactly what the encoding
   yields. Looks like the author's intended inner was a shorter tag and the last group
   drifted, but I report the plaintext, not the guess.)

## Dead ends
1. 26-letter Baconian -> cwbeqcalokntebacnm. Nearly 'cybercamp' (positions 1,3,4,6,7
   matched), which is what tipped me to the alphabet being 24 letters, not the grouping.
2. Tried reversed groups, complemented bits, and all 5 bit-offsets: no 'cybercamp'.
   The grouping was already right; only the alphabet was wrong.
3. Inner string is odd (louebacon). Flagged, not hidden.
