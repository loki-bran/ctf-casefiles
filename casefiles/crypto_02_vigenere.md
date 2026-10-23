# Case file: crypto/02 Vigenere
Track: joserico00/ctf-challenges -> Cryptography/
Room files: Cryptography/vigenere/encoded.txt + info.txt
Flag format: cybercamp{...}

## Artifacts
encoded.txt: eynttcmbr{raiu}
info.txt (Spanish): "Lo que se recupero durante nuestra investigacion fue este llave 'camp'"
  -> "the key we recovered was 'camp'"

## Method
Ciphertext letters are 1:1 shifted, key repeats. Flag prefix must be 'cybercamp', so I
tested key 'camp' against the prefix:  e-c, y-a, n-m, t-p, t-c... derailed early because
this is a KEY-CYPHER, not a shift. Correct rule: P = (C - K) mod 26, key indexed over
letters only (braces not counted).

Scripted P=(C-K)%26 with key 'camp':
  eynttcmbr{raiu} -> cybercamp{rots}

## Flag
cybercamp{rots}

## Dead ends
1. First instinct was "shift cipher, brute all 25 keys". Wrong family.
2. Tried aligning the key over the brace characters too; messed the phase, garbage.
3. Guessed wrong keys before reading info.txt: 'campus', 'camping', 'llave', 'clave',
   'cybercamp'. All garbage. The plaintext key was stated plainly in the hint file,
   in Spanish. Lesson: READ THE HINT FILE. It is not decoration.
