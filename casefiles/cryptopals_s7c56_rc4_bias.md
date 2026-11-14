# Cryptopals Set 7, Challenge 56: RC4, and a keystream that is not uniform

**Status:** SOLVED, reproducible. No outside cold read yet.
**Solver:** `solvers/s7c56.py` (checks), `solvers/s7c56_bias.c` and `solvers/s7c56.c` (rebuilds)
**Date:** 2026-11-02, steps typed out 2026-11-14

Every command below is typed from the repo root:
`git clone https://gitea.com/loki-s3c/ctf-casefiles`

## What to do

Read a 30-byte secret out of an **oracle**. An oracle is a black box: you send it bytes, it sends bytes back, and you never see the key or the table inside it. You can ask it questions; you cannot open it. This one encrypts the secret under a fresh random key on every call, so nothing carries over from one answer to the next except the secret itself. No key to steal, no key to reuse.

What it costs you:

- Two seconds to check the recorded runs. Nothing gets rebuilt.
- A `python3`, and a C compiler if you want to measure a new position yourself. Without a compiler, step 5 is the one step you cannot run, and the file says so rather than shipping a number you have to take on faith.
- About eight minutes of one core and 536,870,912 encryptions if you rebuild the whole attack rather than checking the recorded one.

Each command block below is followed by the output that command printed, pasted exactly, so a block of numbers like `41 11 66 ae 9c` is data and not corruption. Base 16 looks like damage and is not.

`$` starts a command you type. Unmarked lines under it are the machine's output.
A `c`-tagged box is the target's source quoted. The picture is a drawing.

## What you have

- **`data/s7c56_bias.txt`**: measured keystream byte distribution at four positions, 16,777,216 keys. This is what tells you which byte value is overrepresented, and by how much.
- **`data/s7c56_bias2.txt`**: the same measurement from a different seed. This is how you check the spike belongs to RC4 and not to one lucky run.
- **`data/s7c56_recovery.txt`**: the attack's own output at 2^25 encryptions per batch, one line per recovered byte. This is what the margins in step 4 get read from.
- **`data/s7c56_below_threshold.txt`**: the same attack at a quarter of the samples. This is what a failure looks like, and it prints which byte it is unsure about.
- **`solvers/s7c56.py`**: checks the arithmetic of all of the above and prints the recovered text. Run this first.
- **`solvers/s7c56_bias.c`**: the bias measurement. This is how you measure a position nobody has measured for you.
- **`solvers/s7c56.c`**: the attack. This is how you rerun it with your own sample count.

## In plain words

RC4 does not encrypt with a key the way a lock does. It uses the key once to shuffle a 256-entry table, then reads bytes out of that table to make an endless stream, and XORs that stream onto your data. Same key, same stream. Different key, different stream.

The thing that breaks it: that stream is not uniformly random. At some positions one byte value shows up more often than the other 255.

```
position    0    1    2  ...  15   16  ...  31   32
keystream  ..   ..   ..       f0   ..       e0   ..
                            1.033x           1.022x as often as any other value

ciphertext[i] = plaintext[i] XOR keystream[i]

so at position 15:  ciphertext[15] == plaintext[15] XOR f0   happens 1.033x more
                    often than any other value. Count 33.5 million of them,
                    take the most frequent ciphertext value, XOR f0.
```

The oracle takes `request || cookie`, and the request is mine to choose, so I choose its length to slide each cookie byte onto position 16 or 32 in turn. Sixteen request lengths, 30 bytes, every byte on a biased position exactly once.

## Steps

### 1. Check the recorded runs

```
$ python3 solvers/s7c56.py
  bias measurement: 16777216 random 128-bit keys, uniform expectation 65536 per value
  z16 top byte 0xf0: p=0.004035 = 1.033/256 (+8.43 sigma over uniform)
  z32 top byte 0xe0: p=0.003994 = 1.022/256 (+5.76 sigma over uniform)
  ok   both spikes are above 5 sigma: True
  second seed, same two positions: z16 0xf0 (+6.61 sigma), z32 0xe0 (+6.48 sigma)
  ok   a second seed picks the same bias byte: True
  recovery: 16 request lengths, 33554432 encryptions each, 536870912 total
  bytes recovered: 30 of 30
  ok   every cookie position arrives exactly once: True
  ok   every recovered byte is printable ASCII: True
  recovered: BE SURE TO DRINK YOUR OVALTINE
  ok   it equals the cookie the oracle was given: True
  weakest byte: cookie[17] at z32, margin +5.05 sigma
  ok   every byte cleared 3 sigma: True
  same attack at 2^23 per batch: 1 byte(s) wrong, read as BE SURE TO DRINK YOUR _VALTINE
  ok   it loses exactly one byte: True
  ok   that byte's margin is under 1 sigma, so the run flags itself: True
  the byte it lost: cookie[22] at z32, margin +0.55 sigma
  wrong move: assume the biased keystream byte is 0x00 (measured p(0x00)=0.003942 at z16, +2.34 sigma, third place) instead of 0xf0
  ok   that assumption recovers 0 of 30 bytes: True
9 passed, 0 failed
```

Line by line: the spikes are real and reproducible, the cookie comes back whole, the weakest byte still cleared the 3-sigma floor I set before looking at the result, and the run with a quarter of the samples lost exactly one byte. Read the last three lines again before the good news: that failed byte had a margin of 0.55 sigma, which is what noise looks like. The method does not just fail, it fails with a flag on the byte it is unsure about.

### 2. Look at what the spike actually is

```
$ grep "index  15" data/s7c56_bias.txt
index  15 (z16):  top1=0xf0 count=67690 p=0.004035 (1/256=0.003906, +8.43 sigma)  top2=0x67 count=66215 p=0.003947 (1/256=0.003906, +2.66 sigma)  top3=0x00 count=66133 p=0.003942 (1/256=0.003906, +2.34 sigma)
```

`1/256 = 0.003906` is what a uniform byte would give. 0xf0 gets 0.004035, which is 1.033 times as often, 8.43 standard deviations above flat. Note what is not the spike: 0x00 sits in third place at 2.34 sigma, indistinguishable from a fluke. That matters, because 0x00 is the byte everyone quotes for RC4's *second* keystream byte, and it is not the byte at position 16.

The sigma here is the spread of a count if the bytes were uniform: `sqrt(N * (1/256) * (255/256))`. With N=16,777,216 that is 255.5 counts, so a value showing up 67690 times instead of 65536 is 2154 counts of signal on top of a 255-count ruler.

### 3. The wrong move, run

Assume the overrepresented byte is 0x00, because that is the one in every RC4 write-up, and take the most frequent ciphertext value as the plaintext.

```
$ python3 solvers/s7c56.py | grep -A1 "wrong move"
  wrong move: assume the biased keystream byte is 0x00 (measured p(0x00)=0.003942 at z16, +2.34 sigma, third place) instead of 0xf0
  ok   that assumption recovers 0 of 30 bytes: True
```

Zero of thirty. Not a near miss with a few flipped characters: at position 16 every recovered byte is XORed by 0xf0, so all thirty are garbage. This is the whole reason the measurement comes before the attack. I had this exact wrong byte in my head, from a write-up, before I counted anything.

### 4. How many samples is enough

The margin on a byte is how far the winning count sits above the runner-up, in units of that same uniform spread. The run at 2^25 encryptions per batch gave margins from +5.05 to +11.98 sigma. The run at 2^23 gave +0.55 on one byte and got it wrong. Both live in `data/`, so the threshold is not an opinion.

```
$ grep -o "margin=[+-][0-9.]*" data/s7c56_below_threshold.txt | sort -g | head -2
margin=+0.55
margin=+0.85
```

### 5. Measure a position nobody handed you

The two positions above arrive free, in `data/`. This is the same tool they were measured with, run on positions you pick, so the claim "position 48 is weaker" is something you count instead of something you read.

```
$ gcc -O2 -o /tmp/s7c56_bias solvers/s7c56_bias.c -lm && /tmp/s7c56_bias 16777216 424242 15 31 47
samples=16777216  uniform_expect=65536.00  sigma=255.50
index  15 (z16):  top1=0xf0 count=67225 p=0.004007 (1/256=0.003906, +6.61 sigma)  top2=0x43 count=66213 p=0.003947 (1/256=0.003906, +2.65 sigma)  top3=0xde count=66188 p=0.003945 (1/256=0.003906, +2.55 sigma)
index  31 (z32):  top1=0xe0 count=67192 p=0.004005 (1/256=0.003906, +6.48 sigma)  top2=0xfe count=66342 p=0.003954 (1/256=0.003906, +3.15 sigma)  top3=0x00 count=66160 p=0.003943 (1/256=0.003906, +2.44 sigma)
index  47 (z48):  top1=0xd0 count=66434 p=0.003960 (1/256=0.003906, +3.51 sigma)  top2=0xe5 count=66318 p=0.003953 (1/256=0.003906, +3.06 sigma)  top3=0xc9 count=66200 p=0.003946 (1/256=0.003906, +2.60 sigma)
```

Same two winners at 16 and 32, from a seed that was never in `data/`, and 0xd0 still on top at 48 with half the signal. The tool takes about twenty seconds at this count on one core.

### 6. The attack itself, if you have eight minutes

`python3 solvers/s7c56.py --search` recompiles `solvers/s7c56.c` and reruns 536,870,912 encryptions from the committed seed, about seven minutes on one core. That full run is the one I am not putting under the control, because seven minutes on my machine is not a number I can promise for yours.

The block below is the same binary at a quarter of the samples: two minutes, and this is the run step 1 called `1 byte(s) wrong`. Run it if you want to watch the failure come out of a fresh compile instead of out of `data/`:

```
$ gcc -O2 -o /tmp/s7c56 solvers/s7c56.c -lm && /tmp/s7c56 8388608 777777 | tail -2
recovered bytes as base64: BE SURE TO DRINK YOUR _VALTINE
recovered bytes as hex   : 4245205355524520544f204452494e4b20594f5552205f56414c54494e45
```

The underscore is the wrong byte: the same attack at 2^23 per batch reads one byte wrong, and it is the byte step 1 named at +0.55 sigma.

## Why this works

The request is not part of the secret, only its length matters, and length is under my control. So the cookie is not hiding, it is just late. Every byte of it can be walked onto a position where the keystream is measurably lopsided, and at a lopsided position the plaintext byte is the value that the ciphertext hits most often, XORed with a constant.

What the sample count buys is separation from noise, and the number is knowable in advance: signal per sample is the bias excess over 1/256, noise grows as the square root. Strong bias bytes are cheap, weak ones are not, and a bias that is 1.3% over flat needs tens of millions of samples per byte before the win is not luck.

Where this stops: 5.4e8 encryptions for 30 bytes is not an attack you run casually, and an oracle that rate-limits, rotates keys per session, or simply uses a cipher with a flat keystream gives you nothing. RC4 is in this challenge because it is broken in a way that is countable, not because counting is cheap.

## Optional exercise

Position 48 carries 0xd0 at about 1.018/256, weaker than 0xe0 at 1.022. Step 4 says noise grows as the square root of the sample count, so from one measurement you should be able to predict the next. Take the 8M line, predict what 16M gives, then run it:

```
$ gcc -O2 -o /tmp/s7c56_bias solvers/s7c56_bias.c -lm && /tmp/s7c56_bias 8388608 1234 47
samples=8388608  uniform_expect=32768.00  sigma=180.67
index  47 (z48):  top1=0xd0 count=33368 p=0.003978 (1/256=0.003906, +3.32 sigma)  top2=0x2c count=33272 p=0.003966 (1/256=0.003906, +2.79 sigma)  top3=0x02 count=33207 p=0.003959 (1/256=0.003906, +2.43 sigma)
```

Doubling should give `3.32 * sqrt(2) = 4.70`. Now the check:

```
$ gcc -O2 -o /tmp/s7c56_bias solvers/s7c56_bias.c -lm && /tmp/s7c56_bias 16777216 1234 47
samples=16777216  uniform_expect=65536.00  sigma=255.50
index  47 (z48):  top1=0xd0 count=66768 p=0.003980 (1/256=0.003906, +4.82 sigma)  top2=0xfa count=66190 p=0.003945 (1/256=0.003906, +2.56 sigma)  top3=0x2c count=66185 p=0.003945 (1/256=0.003906, +2.54 sigma)
```

+4.82 against a predicted +4.70: the square-root rule is close, and close is the point. Compare it with the same count and the same position under a different seed in step 5, +3.51. Two correct measurements of one weak position, differing by more than the rule's error. So the assumption that broke is the one worth naming: the 255 non-biased values do not all sit at exactly 1/256. They trade probability with each other, and at weak biases that trade is most of the noise. Which is why step 4's floor came from the recorded runs and not from arithmetic on a bias number.

## Reader log

**Read on the gitea page, with context, so not counted as cold.** Xenia, 2026-11-02,
on the published version of this file. She did not name a stuck line; she named two
floor defects instead:

1. `oracle` was used in the first sentence and never defined. Fixed: it is defined
   in the sentence that uses it.
2. `Budget:` was the wrong word for what the reader spends. Fixed: the cost is two
   plain bullets, and the word is gone.
3. Her correction on the fix itself, same day: only the cost needed to be bullets. I
   had cut the whole opening into a list and she said the rest read fine as prose. It
   is prose again. A reader's report is a report, not a licence to rewrite what she
   did not flag.

Her overall verdict, her words: "easy to understand even when you don't code."

Nine readers in, and the defect is still under step 1. A reader who never stalls is
evidence the file is followable, not a pass; the outside cold read is still open. The
question it asks: *at step 3, the most frequent ciphertext value at position 15 is not
the plaintext byte, it is the plaintext byte XORed with a constant. Where does that
constant come from, in this file?*