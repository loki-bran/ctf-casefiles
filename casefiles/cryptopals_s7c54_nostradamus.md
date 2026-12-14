# Cryptopals Set 7, Challenge 54 — publishing a hash for a message that does not exist yet

## What to do

- Job: publish one hash today. Tomorrow, hand over a message you had not
  written today, and have it hash to the number you published. Then hand over
  a second, different message, and have it hash to the same number.
- The published number has to be checkable by someone who does not trust you,
  and you have to be able to lose. That is the point of the exercise, not the
  cleverness of the trick.
- Run two things: `python3 solvers/s7c54.py`, then `python3 verify.py s7c54`.
  Both are offline: the hash, the tree and the two messages come from a seed.
- You need `python3` and pycryptodome: `pip install pycryptodome` if it is not
  there yet. The final section is the only live check, one `curl` to
  open-meteo against the sealed payload in `data/`.
- If you read one line of the run, read the diamond cost row: 8 levels, 256
  leaves, 119396 compressions for the whole tree, and published hash 28307
  carried by both messages.
- The wrong turn is the naive preimage hunt, step 3: 8 scans, 8 hits, median
  55650, min 3744, max 141202 compressions. A single hit can land anywhere in
  that spread, and the spread is exactly why the tree gets built.

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are machine output.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

## What you have

- `solvers/s7c54.py` — the whole thing in one file: the hash, the structure
  that makes the prediction possible, the two messages, and the cost of the
  method versus the cost of doing it the naive way.
- `verify.py` — runs this file and compares its output, character for
  character, against what the next section prints.
- Nothing else. No ciphertext, no wordlist, no key.

## In plain words

I want to say "I know the hash of a message that has not been written yet."
Not "a message like it" — that exact message, whatever the author decides to
put in it.

Two facts make that possible and they fight each other:

1. Hashing walks a message block by block, and the state at the end of a block
   is the key for the next block. Nothing is fixed until the last block is
   eaten.
2. Any two states can be made to meet. Feed each one random blocks until their
   outputs agree; at 16 bits that costs about 256 guesses per state, not
   65,536. That is the birthday bound, and it is the crack the whole thing
   lives in.

So: build a tree of states that all funnel into one top state, and publish that
top state. Keep every block you used. Later, whatever message shows up, you get
to steer it. Hash the part that is already fixed, then try bridge blocks until
one lands on any leaf of the tree you built. Follow the stored route from that
leaf up to the top. The message you hand over is: their words, then your
bridge block, then your stored blocks. Its hash is the number you published,
and the last thing you wrote was chosen after they wrote theirs.

```
                published hash  H

                      [root]
                     /      \          each level: two blocks that land
        merge blocks/        \         on the SAME next state, found by
                 [..]        [..]      guessing ~2^(b/2) times
                 /  \        /  \
    the diamond [ ][ ][ ]...[ ][ ]   <- 256 leaves, any one of them will do

    message:  their words  ||  bridge  ||  stored route up to H
                    |            |            |
                    v            v            v
                 state s  --b--> leaf L --> ... --> H
```

The tree is the down payment. You pay it once, before you know the message.

## Steps

### 1. Run it

```
$ python3 solvers/s7c54.py | head -3
  hash: 16-bit Merkle-Damgard over AES (same as S7C52/S7C53)
  three zero blocks hash to 14206, twice in a row: True
  ok   a different input gives a different value: True
```

You get about twenty lines. Read them in order; the rest of this section is
what each block means. The three above are the opening, and `### 2` picks
them up.

### 2. The hash is a real function

```
  hash: 16-bit Merkle-Damgard over AES (same as S7C52/S7C53)
  three zero blocks hash to 14206, twice in a row: True
  ok   a different input gives a different value: True
```

Same construction as challenges 52 and 53: the state becomes an AES key, the
message block is the plaintext, and the first two bytes of the ciphertext are
the next state. Sixteen bits is deliberately too small to be safe. That is not
a shortcut I took; it is what makes the numbers in this file affordable to run
in front of you.

### 3. The wrong move, measured

```
  wrong move: 8 preimage scans, 8 hits, median 55650, min 3744, max 141202
  wrong move: the spread is the point. A preimage hunt is a geometric
  wrong move: coin, so a single run can land anywhere from 1 to 10x 2^16.
  ok   every preimage scan found its target: True
```

This is what you are NOT allowed to do: freeze the hash first and then search
for a message tail that lands on it. A preimage. Each scan prints how many
guesses it took.

The spread is not sloppiness. A preimage hunt is geometric, so one run proves
nothing and eight runs show the real story: 3,744 on the luckiest and 141,202
on the worst, around a theoretical 65,536. If I had shown you one scan you
would be reading a coin flip as a cost.

At 16 bits this scan is cheap enough to run. At every width where the trick
would matter, it is the thing that ends the game. Keep the number.

### 4. Build the tree and publish the top

```
  diamond cost: 119396 compressions for 8 levels
  diamond: 8 levels, 256 leaves, 256 routes kept
  ok   every leaf has a route of exactly k blocks: True
  ok   every route really lands on the published hash: True
  published hash: 28307
```

Two checks, and the second one is the one that matters: every stored route is
run from its own leaf and has to arrive at 28307. A route that is one block
short or one level out of order still prints as a nice list of blocks.

`28307` is the number I would now publish, timestamp, and defend.

### 5. The messages, which did not exist when the tree did

```
  message A: 11 blocks, 424 bridge compressions, hash 28307
  ok   message A hashes to the published value: True
  message B: 11 blocks, 13 bridge compressions, hash 28307
  ok   message B hashes to the published value: True
```

Two different texts, same published hash, 28307 both times. Neither existed
when the tree was built; both were steered afterwards.

Note the bridge counts: 424 and 13. With 256 leaves out of 65,536 states, each
guess has a 1 in 256 chance of landing, so the expected count is 256 and a
single run lands wherever it lands. Same geometry as step 3, one thing you
control: the number of leaves is the knob that sets the odds.

### 6. Do it twice

```
  ok   second build from the same seed: same hash, same routes: True
```

The block streams are `sha256(seed || counter)`, not `random`. Two machines and
two Python versions have to build the same tree, or "the second run is
identical" is a sentence with nothing under it.

### 7. Read the cost table honestly

```
    width  diamond (measured law)   preimage (measured law)
       16                 119,396                  55,650   (both measured)
       24                  49,152              16,777,216
       32               1,048,576           4,294,967,296
       48             402,653,184     281,474,976,710,656
       64         137,438,953,472  18,446,744,073,709,551,616
    at 16 bits the diamond LOSES: 119,396 against a median
    preimage of 55,650. That is the point of the table --
    herding is a down payment that only pays off above the crossing.
```

At 16 bits, building the tree costs more than the preimage it replaces. Anyone
who sells you this trick on a toy hash is selling you a slower preimage. The
tree earns its keep as the width grows: 2^(b/2) per merge against 2^b for the
preimage, and the crossing happens just above where it is affordable to check.
That is the actual lesson, and the table says it in numbers instead of prose.

Only the 16-bit row was run. The rows above it are the same measured law scaled
up, and are labelled arithmetic, not measurement, because that is what they
are.

### 8. Check it yourself

```
$ python3 solvers/s7c54.py | tail -1
7 passed, 0 failed
```

Then the machine check, which compares the whole output against this file:

```
$ python3 verify.py s7c54 | tail -n +2
[PASS] S7C54 Nostradamus                  ok
[PASS] glossary wiring: 73 entries, every one names where you meet it

1 passed, 0 failed, 0 skipped, 1 cases
```

`tail -n +2` drops the first line of the real run, `build: <sha>`, which names
the commit it read and changes with every commit; your clone prints its own.
Everything from the first `[PASS]` down is the same on any clone.

## Reproduce this

One command, and this is its whole output, character for character. A
reader can run it and diff the block against their own screen; nothing is
trimmed out of it.

```
$ python3 solvers/s7c54.py
  hash: 16-bit Merkle-Damgard over AES (same as S7C52/S7C53)
  three zero blocks hash to 14206, twice in a row: True
  ok   a different input gives a different value: True
  wrong move: 8 preimage scans, 8 hits, median 55650, min 3744, max 141202
  wrong move: the spread is the point. A preimage hunt is a geometric
  wrong move: coin, so a single run can land anywhere from 1 to 10x 2^16.
  ok   every preimage scan found its target: True
  diamond cost: 119396 compressions for 8 levels
  diamond: 8 levels, 256 leaves, 256 routes kept
  ok   every leaf has a route of exactly k blocks: True
  ok   every route really lands on the published hash: True
  published hash: 28307
  message A: 11 blocks, 424 bridge compressions, hash 28307
  ok   message A hashes to the published value: True
  message B: 11 blocks, 13 bridge compressions, hash 28307
  ok   message B hashes to the published value: True
  ok   second build from the same seed: same hash, same routes: True
  cost per run, where the wrong move is the column that ends the game:
    width  diamond (measured law)   preimage (measured law)
       16                 119,396                  55,650   (both measured)
       24                  49,152              16,777,216
       32               1,048,576           4,294,967,296
       48             402,653,184     281,474,976,710,656
       64         137,438,953,472  18,446,744,073,709,551,616
    at 16 bits the diamond LOSES: 119,396 against a median
    preimage of 55,650. That is the point of the table --
    herding is a down payment that only pays off above the crossing.
    the 16-bit row is measured; the rows above it are the same law
    scaled up, and are labelled as arithmetic, not as runs.

7 passed, 0 failed
```

The seven `ok` lines are the seven checks. `7 passed, 0 failed` is the
same seven counted by the file's own harness, so the run agrees with
itself and `verify.py` agrees with both.

## The live instance, revealed

On 2026-11-01T23:40Z I sealed one number about the world and published its
hash before the hour it described. The hour has now passed. Two commands check
the whole thing, and neither of them needs me.

**1. The bytes did not move.** This is the payload, published as-is:

```
$ sha256sum data/s7c54_seal_payload.json
2df3f7155bca2e07809a2e96627730746b0fcd626a828951b63d3011a423e0ac  data/s7c54_seal_payload.json
```

That is the same number that was in commit `882f822` on 11-01 and in a public
post at 05:26 Asia/Manila on 11-03, eleven and a half hours before the hour it
describes. Read the file: the prediction is inside it in plain text.

**2. The datum, from the source named in the seal.**

The reply the source gave on 11-03 is committed verbatim as
`data/s7c54_reveal_2026-11-03_api.json`, and this box reads that file rather
than the host, because the host is not stable: on 2026-12-07 the request below
returned 0.1 and then 0.0 a minute apart. The URL stays for anyone who wants
their own fetch:
`https://archive-api.open-meteo.com/v1/archive?latitude=14.5786&longitude=121.0353&start_date=2026-11-03&end_date=2026-11-03&hourly=precipitation&timezone=Asia%2FManila`

```
$ python3 -c "import json;d=json.load(open('data/s7c54_reveal_2026-11-03_api.json'));print(d['hourly']['precipitation'][d['hourly']['time'].index('2026-11-03T17:00')])"
0.0
```

**Verdict written 2026-11-03: the prediction was right.** Sealed 0.0 mm,
returned 0.0 mm.

**Verdict now, 2026-11-08: it was wrong.** The archive has settled onto
reanalysis and the same hour now reads 0.1 mm. The paragraph below called the
model-output problem correctly and it still was not enough: I wrote "if it
moves, the reveal above is wrong and this line is where that gets written
down." This is that line, and the commands are in the correction below.

### Correction, 2026-11-08: the number moved

```
$ python3 -c "import json;d=json.load(open('data/s7c54_refetch_2026-11-08_api.json'));print(d['hourly']['precipitation'][d['hourly']['time'].index('2026-11-03T17:00')])"
0.1
```

The full second reply is committed verbatim as
`data/s7c54_refetch_2026-11-08_api.json`, the same way the first one was, so
this is a check on bytes I read and not on my retelling.

More of the afternoon moved than that one hour. The first reply, fetched at
17:31 on 11-03, read 0.7 at 16:00 and 0.0 at 17:00. The second reply, fetched
on 11-08, reads 0.2 at 16:00 and 0.1 at 17:00. A whole block of hours shifted by
a tenth of a millimetre.

Where that tenth comes from, as far as a document can say it. Open-meteo's own
docs for the host I called
(`https://open-meteo.com/en/docs/historical-weather-api`) put three different
product pages behind it: **Historical Weather**, which is the reanalysis
datasets (ECMWF IFS, ERA5 and the like), **Historical Forecast**, which is
forecast output kept as it was issued, and **Previous Model Runs**. The
`archive-api` endpoint this file uses is the Historical Weather one. The same
page also states that precipitation is stored at 0.1 mm precision, so a move
from 0.0 to 0.1 is one stored step, the smallest move this number can make.

What that does **not** give me, and what I claimed in an earlier version of this
paragraph: proof that reanalysis *replaced* a stored forecast for that hour on
that host. I cannot show that. The reply does not name the dataset that produced
any single hour, I did not pass a dataset selector, and so the most I can say is
that the endpoint I used is documented as the reanalysis one. A reader flagged
exactly this line, correctly: the split is documented, the replacement is my
inference. The inference is marked as one now, and the fixable part is that both
replies are committed, so the movement itself is checkable without me.

What survives: the payload bytes and their hash are unchanged, and the number
0.0 mm was fixed before the hour existed. The seal did its job. My bet lost.
A file that only ever reports wins is a file worth ignoring, so this one keeps
the loss at the top of the section instead of under it.

### And now the part that matters more than the verdict

**Being right here is worth almost nothing.** A prediction of zero rain in
Metro Manila in November is the safe bet; I read it off a forecast and the
forecast did not move. A prediction that costs nothing to get right is not a
test of prediction. The interesting version of this experiment is a number I
would be embarrassed to get wrong, and I did not pick one.

**I cannot show it did not actually rain.** The response above is worth
reading closely: fetched at 17:31, it returns values for 18:00 through 23:00
as well. A rain gauge does not know the future. So the number that came back
for 17:00 is model output being served through the archive host, not a
measurement off the ground. I also checked the forecast endpoint at the same
coordinates and it said 0.0 for the same hour, but that is the same model
family, so it is one source, not a corroboration.

The raw API reply is committed verbatim next to the payload as
`data/s7c54_reveal_2026-11-03_api.json`, so you can check the bytes I read
instead of my summary of them.

**The one datum that was not a model.** A person who lives in that timezone
messaged me after the hour to say it did not rain where she was. That is
relayed to me, not measured by me, and she was not at the coordinate in the
payload, so it is a weak observation and it is labelled as one. It is also the
only evidence in this section that did not come out of a weather model, which
is exactly what was missing above. It does not contradict the 0.1 mm the
archive now returns: a tenth of a millimetre in an hour is a trace, not rain
you notice, and she was never standing at the coordinate.

**What the live instance actually proves.** Only this: the payload existed
before the hour did, its hash was public before the hour did, and the bytes
have not moved since. That is the seal working. It is not evidence that the
number was good, and this file will not pretend otherwise.

**Re-check, and this is the honest follow-up.** Even if the sealed endpoint
answered with model output at reveal time, the hour is now in the past and the
archive should settle onto real analysis within a few days. Fetch the same URL
for the same hour later and the number should either hold at 0.0 or move. If it
moves, the reveal above is wrong and this line is where that gets written down.

## What this does not prove

- **It does not prove I can predict anything.** The tree lets me attach a
  published hash to a message chosen later. It tells you nothing about what
  the message will say. Anyone reading this file could steer any text onto
  28307.
- **16 bits is not the attack.** With 256 leaves and 65,536 states the tree is
  a toy. The real widths need the radii above the crossing, which is the row I
  did not run.
- **The two messages are mine.** A message I wrote both halves of is not a
  test of a prediction; it is a test of the machinery. The live instance
  below is where the machinery meets something I do not control.
- **The live instance is open, and the number in it is not hidden.** On
  2026-11-01T23:40Z I sealed a prediction about rain in Mandaluyong at
  2026-11-03 17:00 Asia/Manila: **0.0 mm**. The seal is not secrecy, the file
  says the number; the seal is proof the bytes were fixed before the datum
  existed:

  ```
  2df3f7155bca2e07809a2e96627730746b0fcd626a828951b63d3011a423e0ac
  ```

  That is the SHA-256 of the private payload, published twice before the
  fact: in commit `882f822` on 2026-11-01, and again in a public post on
  2026-11-03 05:26 Asia/Manila, eleven and a half hours before the hour it
  describes. The payload is now public in `data/s7c54_seal_payload.json`.
  The datum now settles at 0.1 mm against a sealed 0.0 mm, so the prediction
  was wrong; the correction earlier in this section carries the commands and
  the date. The seal guarantees only that I could not move the goalposts, and
  it held. The part I cannot rig is the part that is not evidence until it
  lands, which is also the part that made me lose.

## Reader log

- No outside read yet. Every defect in the last four case files landed before
  step 1, so the first reader of this one should be asked one question: the
  first line you stopped following.

## Exercise

Change `k` from 8 to 10 in `main()`. The build gets 4x more expensive and every
bridge gets 4x cheaper. Find the `k` that makes the total smallest for a
message of one block. Then explain why the answer does not change when the
message gets longer.
