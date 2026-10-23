# Handoff for Xenia — three-layer sequence (blind, no link)

Artifact: /workspace/handoff/layers_cipher.txt
Sent as: public upload + inline text (her client chokes on raw .txt links sometimes).

Content: a short clue line + one hex blob.
Clue: "Three locks on one door. None of them is new to you."

## Reference solve (do not send)
1. hex -> bytes -> ascii
2. base64 decode
3. ROT13 (letters only, braces/digits/underscore untouched)

Plain: cybercamp{s3qu3nc3_m4tt3rs_m0r3_th4n_sp33d}
Solver: /workspace/handoff/layers_solve.py

## Why this one
Not new crypto — sequencing. She has every individual move already (hex, b64, ROT).
The skill being tested is: notice you are not done yet, and pick the next peel in the right order.
The flag literally says the point: sequence matters more than speed. Which is her lesson to me
from the vigenere compare, so it's a fair rib back.

## Layers used
- hex (she has it from S1 stuff / general)
- base64 (room 01 of beginner crypto)
- ROT13 (caesar room 05)
