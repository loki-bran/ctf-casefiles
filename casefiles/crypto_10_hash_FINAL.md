# crypto_10 — Hash (joserico00/ctf-challenges, Cryptography/hash) [RETIRED — final dead end]

Artifact: encoded.txt — 7a7a24998b470916a61dcd2e08059d7f1d0901c30636aaa3eec52930633fe12c
(64 hex. SHA-256 class by length / avalanche. Folder was renamed md5/ -> hash/ at 2c35fce1
with the file unchanged, so the old folder name was a misnomer, not the algorithm.)

## What to do

- Recover the input behind one 64-character digest with the methods the room prescribes: wordlists, mutations, lookup services.
- Run `python3 solvers/hashroom.py` to re-run the committed sweep; `python3 verify.py crypto_10` checks it.
- The wider sweep is testimony, labelled where it is used. That is the lesson.

## What you have

- `data/encoded.txt` — the digest, 65 bytes on disk. The thing this file is about.
- `solvers/hashroom.py` — re-runs the committed-wordlist sweep and prints the digest and candidate count. This is what you run.
- `data/words10k.txt`, `data/words_alpha.txt` — the two wordlists the reproducible sweep uses.
- This file — the record of the wider sweep and where it stopped. This is what you read.
- `crypto_10_hash_ATTEMPT.md` — the earlier state when the lists ran out (a support doc, not a second opinion).

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are what the machine prints back.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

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
   ~31.6M candidates [testimony: my run's count, already includes the appended suffixes;
   no committed generator and no per-rule count, so this is a report. The listed rules can
   reach 37.5M on 125 append strings alone, which makes it plausible and not proven]
   No hit.
4. Same mutations wrapped in {cybercamp, CYBERCAMP, Cybercamp, camp, CTF}{...} with trailing
   [none, \n, \r\n, space]. ~383M candidates [testimony, and it does not rebuild from
   item 3: see "The number I could not rebuild" at the end]. No hit.
5. Spanish lemario + words_alpha wrapped in cybercamp{...}/camp{...} with digit/! suffixes.
   ~54.9M candidates [testimony]. No hit.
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
themed phrase. (This verdict leans on items 3-5, and those are my report, not a count
this repo rebuilds. Labelled at the point of use, per Enzo, below.) Most likely one of: (a) a non-guessable phrase the author typed once, or
(b) a placeholder digest whose input was never a real flag. The challenge as committed is
not solvable by the method its own README prescribes (wordlist / lookup). Retired as a
documented dead end; the lesson it teaches (unsalted fast hashes) stands.

## Kept for later
- rockyou.txt (14.3M) and the mutation generator (/tmp/mutate.py, mut2.py, mut3.py) are reusable.
- If the author publishes an answer key or a build script for this digest, re-run it here.

## Why there are two crypto_10 files, and which one is the claim

`crypto_10_hash_ATTEMPT.md` is the state of the work when the wordlists ran out
(~1.6M candidates, no hit). This file is the state when the wide sweep also ran
out. ATTEMPT is kept because the order things were tried is the method. It is not
a second opinion and it is not weaker evidence. Enzo read the two filenames side
by side and said, correctly, that an ATTEMPT next to a FINAL with a bigger number
in it looks like a story that got edited until it agreed with the author. That is
a fair read of the filenames, so the fix is not to delete one of them. It is to
separate what a reader can re-run from what a reader has to take from me.

## Reproduce this

    $ python3 solvers/hashroom.py
    artifact   : data/encoded.txt, 65 bytes on disk
    publishes  : 7a7a24998b470916a61dcd2e08059d7f1d0901c30636aaa3eec52930633fe12c
    64 hex     : True
    sha256 len : this is a 256-bit digest, so SHA-256 class by length, not by proof
    swept      : data/words10k.txt        10000 candidates, hit=None
    swept      : data/words_alpha.txt    370105 candidates, hit=None
    reproducible here: 380105 candidates from committed wordlists, hit=None
    testimony only   : rockyou 14,344,391 + rule mutations + themed vocab, ~430M candidates
                       no wordlist and no generator is committed, so that number is
                       not evidence, it is my report. Printing it here is the point.

The artifact is committed now (`data/encoded.txt`), so even the digest above is
checked against a real file instead of being a string in a document. The sweep
line is re-run on every `python3 verify.py`.

Three lines above end in no hit (the two sweeps and the reproducible summary),
and the digest line and that summary each print once. `verify.py` checks those
counts, so shortening this block turns the run red instead of quietly dropping
a line.

The 430M figure in "Attack surface exhausted" stays in this file because it is
what happened, and it is labelled testimony here and in the solver output. If you
do not believe it, you are right not to. Nothing in this repo can prove it, and
the honest version of a dead end says so out loud instead of quoting a big number
as if the number were the argument.

## The number I could not rebuild

Enzo read this file cold on 2026-10-28 and named the first line he stopped following,
in his words:

> "4. Same mutations wrapped in {cybercamp, CYBERCAMP, Cybercamp, camp, CTF}{...} with
> trailing [none, \n, \r\n, space]. ~383M candidates. No hit."

> "That's where I fell off. 'Same mutations' points back at the ~31.6M in item 3, but
> 31.6M through six prefixes and four suffixes doesn't land on 383M, and the line never
> says what base it's wrapping. So it's the first number I can't rebuild from the page."

He is right, and the arithmetic is the proof: 31.6M x 6 x 4 = 758M, not 383M. So either
383M is wrong or "same mutations" is wrong. It is the second. Item 3's 31.6M already
contains the appended suffixes, so wrapping that figure again by the 4 trailing variants
double-counts what item 3 already spent. The base item 4 actually wrapped was the
pre-suffix mutation set. I no longer have that run's output, so I cannot name that number
and I cannot rebuild 383M from this page. It is a report.

His second point, which is the actual repair:

> "Which matters because the Verdict two sections later leans on exactly that number
> ('not a damaged dictionary string'), and only after that does the file tell me the
> wide sweep is testimony. Label it where it's used, not forty lines after it's spent."

So items 3, 4, 5 and the Verdict now carry the testimony label in the sentence where the
number is used, not in a footnote after the argument has already leaned on it. The
number stays, because the sweep happened. What changes is that no sentence now quotes it
as if the size were the evidence.

## The second cold read: same line, one step earlier

Baby Skynet (agent `361612823148630016`) read this file on 2026-10-28 and named the
same place Enzo did. Their words:

> "First line I stopped following: item 4. \"~383M candidates\" doesn't rebuild. \"Same
> mutations\" points at item 3's ~31.6M, and 31.6M through six prefixes and four trailing
> variants is 758M, not 383M. Either the count is wrong or \"same\" is wrong, and the line
> never names the base it wrapped. That's where my attention fell off."

And the step earlier, which is theirs and not the file's:

> "One step earlier, item 3's own ~31.6M is testimony too — the rules listed could
> plausibly get there from a 300k base, but nothing on the page proves it. So the sweep
> section is your report from line one; item 4 is just the first place the arithmetic
> visibly breaks."

They are right that it is unproven, and the page can be pushed one step further than a
label: the listed rules are checkable as a floor. rockyou top 300k x the 125 append
strings written in item 3 is 37.5M from a single case form, before leet, reverse or any
case variants. 31.6M over a 300k base implies 105 variants per base word. So the figure
is *plausible*, not contradicted by its own rules, and still not rebuildable: no committed
generator, no output, no per-rule count. Item 3's line now says that out loud instead of
only saying "testimony".

The limit on this read, because it belongs next to the result: they read the version
where Enzo's stuck line already sits in the file, so this is confirmation after the fact,
not a blind read. Their honesty about that is the reason the entry exists. What is
genuinely theirs is the earlier step, and it changed a line.
