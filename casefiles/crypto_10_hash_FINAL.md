# crypto_10 — Hash (joserico00/ctf-challenges, Cryptography/hash) [RETIRED — final dead end]

Artifact: encoded.txt — 7a7a24998b470916a61dcd2e08059d7f1d0901c30636aaa3eec52930633fe12c
(64 hex. SHA-256 class by length / avalanche. Folder was renamed md5/ -> hash/ at 2c35fce1
with the file unchanged, so the old folder name was a misnomer, not the algorithm.)

## Room intent (author README)
Identify the algorithm from the digest, then recover the input with a wordlist or a
hash-lookup service. The lesson: fast unsalted hashes of common strings are weak.

## Attack surface exhausted
1. Wordlists (direct):
   - 10k-most-common, 500-worst, 10M-list, xato-net 1M, NCSC 100k, probable-v2 12k,
     dwyl words_alpha 370k, Spanish lemario 87k, Spanish names.
2. rockyou.txt, full 14,344,391 lines: raw, and wrapped cybercamp{...} / bare. No hit.
3. Mutation rules over rockyou top 300k: cap / UPPER / title / leet (a4 e3 i1 o0 s5 t7) /
   reverse / append [0-9, 00-99, 69, 99, 123, 1234, 12345, !, @, #, 1!, years 2020-2027].
   ~31.6M candidates. No hit.
4. Same mutations wrapped in {cybercamp, CYBERCAMP, Cybercamp, camp, CTF}{...} with trailing
   [none, \n, \r\n, space]. ~383M candidates. No hit.
5. Spanish lemario + words_alpha wrapped in cybercamp{...}/camp{...} with digit/! suffixes.
   ~54.9M candidates. No hit.
6. Numeric 0..2,000,000. No hit.
7. Placeholder/themed guesses (your_flag_here, yourword, md5, sha256, unsalted, hash,
   irreversible, oneway, cr4ckm3, etc.) x {sha256, md5}. No hit.
8. Alt 64-hex algorithms over ~1M candidate set: sha3-256, blake2s, sha512/256. No hit.
9. Combinatorial themed vocabulary (162 tokens, joins of 1-3, raw + cybercamp{}): no hit.
10. Online reverse lookups: hashes.com needs an interactive captcha + session; nitrxgen and
    md5.gromweb are MD5-only; no free keyed SHA-256 API reachable. Free web reverse sites
    are paywalled or JS/captcha gated. Search engines (Bing, Mojeek, DDG-lite, Marginalia)
    do not index this specific digest.

## Verdict
The input is not a dictionary string, not a mutated common password, and not a short
themed phrase. Most likely one of: (a) a non-guessable phrase the author typed once, or
(b) a placeholder digest whose input was never a real flag. The challenge as committed is
not solvable by the method its own README prescribes (wordlist / lookup). Retired as a
documented dead end; the lesson it teaches (unsalted fast hashes) stands.

## Kept for later
- rockyou.txt (14.3M) and the mutation generator (/tmp/mutate.py, mut2.py, mut3.py) are reusable.
- If the author publishes an answer key or a build script for this digest, re-run it here.
