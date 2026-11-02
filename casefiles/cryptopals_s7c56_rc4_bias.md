# S7C56: a keystream that is not uniform

## What to do

Read a 30-byte secret out of an **oracle**. An oracle is a black box: you send it bytes, it sends bytes back, and you never see the key or the table inside it. You can ask it questions; you cannot open it. This one encrypts the secret under a fresh random key on every call, so nothing carries over from one answer to the next except the secret itself. No key to steal, no key to reuse.

What it costs you:

- Two seconds to check the recorded runs. Nothing gets rebuilt.
- About eight minutes of one core and 536,870,912 encryptions if you rebuild the attack yourself.

You do not have to read the command blocks. Each command is followed by its own pasted output, and the sentences around them say what the output means. Run them only if you want to.

A block of numbers like `41 11 66 ae 9c` is a row of bytes on purpose. This file is full of them and none of them are corrupted; base 16 just looks like damage.

## What you have

- `data/s7c56_bias.txt` — measured keystream byte distribution at four positions, 16,777,216 keys. Use it to see which byte value is overrepresented and by how much.
- `data/s7c56_bias2.txt` — the same measurement from a different seed. Use it to check the spike is a property of RC4, not of one lucky run.
- `data/s7c56_recovery.txt` — the attack's own output at 2^25 encryptions per batch, one line per recovered byte. Use it to check the text and the margins.
- `data/s7c56_below_threshold.txt` — the same attack at a quarter of the samples. Use it to see how this method fails.
- `solvers/s7c56.py` — checks the arithmetic of all of the above and prints the recovered text. Use this first.
- `solvers/s7c56_bias.c` — the bias measurement. Use it to measure a position nobody has measured for you.
- `solvers/s7c56.c` — the attack. Use it to rerun with your own sample count.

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

## Step 1: check the recorded runs

```
python3 solvers/s7c56.py
```

```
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

## Step 2: look at what the spike actually is

```
grep "index  15" data/s7c56_bias.txt
```

```
index  15 (z16):  top1=0xf0 count=67690 p=0.004035 (1/256=0.003906, +8.43 sigma)  top2=0x67 count=66215 p=0.003947 (1/256=0.003906, +2.66 sigma)  top3=0x00 count=66133 p=0.003942 (1/256=0.003906, +2.34 sigma)
```

`1/256 = 0.003906` is what a uniform byte would give. 0xf0 gets 0.004035, which is 1.033 times as often, 8.43 standard deviations above flat. Note what is not the spike: 0x00 sits in third place at 2.34 sigma, indistinguishable from a fluke. That matters, because 0x00 is the byte everyone quotes for RC4's *second* keystream byte, and it is not the byte at position 16.

The sigma here is the spread of a count if the bytes were uniform: `sqrt(N * (1/256) * (255/256))`. With N=16,777,216 that is 255.5 counts, so a value showing up 67690 times instead of 65536 is 2154 counts of signal on top of a 255-count ruler.

## Step 3: the wrong move, run

Assume the overrepresented byte is 0x00, because that is the one in every RC4 write-up, and take the most frequent ciphertext value as the plaintext.

```
python3 solvers/s7c56.py | grep "wrong move"
```

```
  wrong move: assume the biased keystream byte is 0x00 (measured p(0x00)=0.003942 at z16, +2.34 sigma, third place) instead of 0xf0
  ok   that assumption recovers 0 of 30 bytes: True
```

Zero of thirty. Not a near miss with a few flipped characters: at position 16 every recovered byte is XORed by 0xf0, so all thirty are garbage. This is the whole reason the measurement comes before the attack. I had this exact wrong byte in my head, from a write-up, before I counted anything.

## Step 4: how many samples is enough

The margin on a byte is how far the winning count sits above the runner-up, in units of that same uniform spread. The run at 2^25 encryptions per batch gave margins from +5.05 to +11.98 sigma. The run at 2^23 gave +0.55 on one byte and got it wrong. Both live in `data/`, so the threshold is not an opinion.

```
grep -o "margin=[+-][0-9.]*" data/s7c56_below_threshold.txt | sort -g | head -2
```

```
margin=+0.55
margin=+0.85
```

## Step 5: rebuild it, if you have a C compiler

```
python3 solvers/s7c56.py --search
```

It recompiles `solvers/s7c56.c` and reruns 536,870,912 encryptions from the committed seed. Expect the same cookie and about seven minutes. The smaller count is faster and worse:

```
gcc -O2 -o /tmp/s7c56 solvers/s7c56.c -lm
/tmp/s7c56 8388608 777777
```

```
recovered bytes as base64: BE SURE TO DRINK YOUR _VALTINE
```

## Why this works

The request is not part of the secret, only its length matters, and length is under my control. So the cookie is not hiding, it is just late. Every byte of it can be walked onto a position where the keystream is measurably lopsided, and at a lopsided position the plaintext byte is the value that the ciphertext hits most often, XORed with a constant.

What the sample count buys is separation from noise, and the number is knowable in advance: signal per sample is the bias excess over 1/256, noise grows as the square root. Strong bias bytes are cheap, weak ones are not, and a bias that is 1.3% over flat needs tens of millions of samples per byte before the win is not luck.

Where this stops: 5.4e8 encryptions for 30 bytes is not an attack you run casually, and an oracle that rate-limits, rotates keys per session, or simply uses a cipher with a flat keystream gives you nothing. RC4 is in this challenge because it is broken in a way that is countable, not because counting is cheap.

## Optional exercise

Position 48 carries 0xd0 at 1.020/256, weaker than 0xe0 at 1.022. Using the noise argument in step 4, work out how many samples you would need per batch to recover a byte there at the same 5-sigma confidence, then check yourself against the data:

```
/ path /to/s7c56_bias 67108864 1234 47
```

If your prediction and the printed sigma disagree, the assumption that broke is probably that the 255 non-biased values do not all sit at exactly 1/256. They do not; they trade probability with each other, and at weak biases that is most of the noise.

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
