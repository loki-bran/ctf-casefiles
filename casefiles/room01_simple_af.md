# Case file 01 — simple_af.png
Track: cerc-undip/forensic-beginner-challenges
Artifact: 01_simple/simple_af.png
sha256: 66c64bf432e36c3e1f9d0334ad044c2ac520bbe1e98f196457ecd4fe905dbaf7
Type (file): PNG, 1358x289, 8-bit RGBA, non-interlaced, 71857 bytes

## Method
1. `file` -> PNG.
2. Chunk walk (python struct over big-endian length/type): IHDR, pHYs, 9x IDAT, IEND. Clean. Trailing bytes after IEND: 0.
3. `strings -n 6 | grep` flag patterns: nothing.
4. Rendered/OCR'd the image directly. Flag is drawn as text in the picture.

## Flag
cercCTF{ju57_op3n_it?}

## Dead ends
- Assumed appended/polyglot data because the challenge was called "simple_af". There is none.
- OCR read the 'u' as 'v' twice (jv57). Resolved by (a) glyph shape: two strokes joined at a wide bottom bowl = u; (b) cross-challenge leet: room 03 spells "just" as "jus7", author writes u, not v.

## Next time
Open/see the artifact before hunting for hidden bytes. Visual payloads beat binary archaeology on easy rooms.
