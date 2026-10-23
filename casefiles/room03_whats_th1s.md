# Case file 03 — whats_th1s (no extension)
Track: cerc-undip/forensic-beginner-challenges
Artifact: 03_no_ext/whats_th1s
sha256: 2c76e4656b1a17a72abad2cde7f4ce31973c970666041edd283d8c50a20baec2
Type (file): PNG, 1847x281, 8-bit RGBA, 76791 bytes (extension stripped)

## Method
1. No extension -> identify by magic bytes with `file`. Outcome: PNG.
2. Chunk walk: clean (IHDR, pHYs, 9x IDAT, IEND), 0 trailing bytes.
3. `strings`: nothing.
4. Rendered + OCR -> flag drawn as text in the image.

## Flag
cercCTF{ext3n510n_is_jus7_t3x7}

## Dead ends
The filename taunts you toward "unknown format". Ignore names; read magic bytes.

## Next time
Same as room 01: see the image before dissecting it.
