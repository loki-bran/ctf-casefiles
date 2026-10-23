# Case file 02 — h3re.jpg
Track: cerc-undip/forensic-beginner-challenges
Artifact: 02_string/h3re.jpg
sha256: 13227d5bfed6c0664de05888d27722926789e1bc5d38a9b8961fb1dae6857ffd
Type (file): JPEG, JFIF 1.01, progressive, 236x342, 18015 bytes

## Method
1. `file` -> JPEG.
2. `strings -n 6 <file> | grep -iE 'ctf|flag|undip'` -> flag sits in the string dump (metadata/comment region).

## Flag
cercCTF{s1mpl3_i5_fum}

## Dead ends
None. One-liner room by design. The whole point is "strings first".

## Next time
Nothing to change. This is the cheap first move on every artifact.
