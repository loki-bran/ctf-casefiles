# Case file: crypto/01 base64
Track: joserico00/ctf-challenges -> Cryptography/
Room file: Cryptography/base64/encoded.txt
Flag format: cybercamp{...}

## Artifact
Y3liZXJjYW1we2FsbHlvdXJiYXNlc2JlbG9uZ3RvdXN9
(one line, base64 charset, no padding)

## Method
Recognition first, not force. Trailing '=' absent but the charset and length were
classic base64, and the leading Y3liZXJjYW1w is literally 'cybercam'. Decoded in one shot:

  base64 -d  ->  cybercamp{allyourbasesbelongtous}

## Flag
cybercamp{allyourbasesbelongtous}

## Dead ends
None. This is the handshake room of the track. I read the bytes before touching them,
so I didn't repeat the room-01 mistake of hunting for hidden data.
