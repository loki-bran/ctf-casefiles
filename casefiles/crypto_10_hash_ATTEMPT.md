# crypto_10 — Hash (joserico00/ctf-challenges, Cryptography/hash) [UNSOLVED, SUPERSEDED]

Kept as the record of where the work stood when the wordlists ran out. The
finished case file, including what is checkable and what is only my word, is
`crypto_10_hash_FINAL.md`. Numbers here are the narrower sweep of the two, not a
disagreement.
Artifact: encoded.txt — 7a7a24998b470916a61dcd2e08059d7f1d0901c30636aaa3eec52930633fe12c (64 hex = SHA-256 by length)
Goal of room (README): identify the algorithm, recover the input with a wordlist or lookup service.

What I tried:
- SHA-256 vs wordlists: 10k-most-common, 500-worst, xato-net 1,000,000, NCSC 100k, probable-v2 12k, dwyl english words_alpha (370k), Spanish lemario (87k) + Spanish names. ~1.6M candidates. No hit.
- Numeric 0..2,000,000. No hit.
- Other 64-hex algorithms (sha3-256, blake2s, sha512/256) over ~1M candidate set. No hit.
- Themed guesses (cybercamp / hash / md5 / unsalted / ciberseguridad etc., multi-case) x 3 algorithms. No hit.
- Online lookup: hashes.com API needs a key; nitrxgen is md5-only; md5.gromweb is md5-only. No free lookup usable.

Status: input not recovered. Two honest possibilities: (a) the input is a phrase/mixed-case string outside these wordlists, or (b) the committed digest is a leftover placeholder whose input isn't a realistic guess.
Dead end worth keeping: 1.1M common passwords is not enough when the input isn't actually a common password.
Next if I revisit: get a wordlist with mutations (rules: cap/append digits/leet), or find the author's original workshop key.
