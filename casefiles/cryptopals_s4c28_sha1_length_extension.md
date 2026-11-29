# S4C28: a server that puts the secret on the front

## What to do

Get the toy server to accept a message it never tagged, one that ends in
`&admin=true`, without ever learning the secret.

- Take about twenty-five minutes, one `python3` and nothing else: no packages,
  no network, no data files, no wordlists. The solver is 140 lines, comments
  included, and every command runs from the repo root.
- Job: run one solver, then check four claims in its output yourself instead of
  taking my word for them: that its own SHA-1 is the real one (two lines, one
  block and two blocks), that the padding is 28 bytes with bit length `0x120`,
  that the "obvious" extension is rejected, and that four of five wrong secret
  lengths are rejected too.
- The fixture: the server's secret is 16 bytes, and the one message you were
  given a tag for is `user=guest&role=user`. That tag is the only one you ever
  see.
- Step 4 is the wrong move, labelled as one, on purpose: compute the padding
  from the 20-byte message and forget the secret in front of it. 44 bytes of
  glue instead of 28, and the server says no.
- Step 6 is the control. Flip one bit of your own forged tag and it is rejected,
  then hash the forged message given the true secret and compare, so "accepted"
  cannot mean a server that says yes to anything.
- Step 7 guesses the secret length five ways, 12, 14, 16, 18 and 40. Only 16 is
  accepted, including the two guesses, 14 and 18, that sit in the same 64-byte
  block as the truth.
- The run is fifteen fixed lines with nothing random in it. Step 8 runs it twice
  and prints `two runs identical: True`.

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are the machine's output.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

## What you have

- `solvers/s4c28.py` -- the toy server *and* the attack, in one file. This is
  what you run. It builds the secret itself, so the run can be checked against
  the truth at the end.
- `casefiles/cryptopals_s4c28_sha1_length_extension.md` -- this file. This is
  what you compare the run against.
- `python3` -- standard library only. `hashlib` and `struct` are the two things
  imported.
- A terminal, if that word is not obvious yet: [GLOSSARY.md](../GLOSSARY.md),
  entry **Terminal**.
- Words used below -- hash, digest, MAC, padding, block, state, big-endian --
  are in [../GLOSSARY.md](../GLOSSARY.md). A word missing from there is a defect
  in this repo and I want to know which one.

## In plain words

The server authenticates with `sha1(secret || message)`. The secret sits at the
front and only the server has it, so only the server can produce the tag. That
is the whole idea.

It breaks because SHA-1 eats the message 64 bytes at a time and carries five
numbers from one block to the next. The digest you are handed is not a secret
answer. It is the state of the machine, read off after the last block. Hand that
reading back in as a starting state and you can keep hashing:

```
server hashed      secret || message || padding     -> the tag you were given
you continue                                  padding || extra   -> your tag
                                               ^ the machine's  ^ yours
```

The one thing you have to get right is that `padding`. It is real bytes:
one `0x80`, then zero bytes, then the length of everything before it. And those
bytes end up *inside* the forged message, because the server will hash exactly
the bytes you hand it:

```
server hashed      secret | message        | padding  | 
your message       secret | message        | padding  | extra
                            ^ offered to the server as ordinary text
```

## Steps

### 1. Run the whole thing

Steps 2 to 7 pull single lines back out of this one output with `head` and
`grep`, so each claim can be compared on its own. Running it once here is the
whole install-and-run.

```
$ python3 solvers/s4c28.py
sha1 matches hashlib:             True
sha1 matches hashlib (2 blocks):  True
server tag bytes:                 6df163dc08d4060f59db9ba5a62e406b1220efee
server accepts the original:      True
glue inserted:                    28 bytes
forged tag:                       68c939e15cd20e69ab20afbe6eb611642c66855a
server accepts the forged tag:    True
tag with one bit flipped:         False
wrong secret length, several guesses:
  secret_len=12: glue 32 bytes -> accepted False
  secret_len=14: glue 30 bytes -> accepted False
  secret_len=16: glue 28 bytes -> accepted True
  secret_len=18: glue 26 bytes -> accepted False
  secret_len=40: glue 68 bytes -> accepted False
truth check, given the secret:    True
```

Those are all fifteen lines, in order. Nothing is random in this run, so your
numbers should be exactly these; if they are not, something differs and the rest
of the file is not about your run.

### 2. Prove the hash before you trust it

The attack lives inside the compression function, so `hashlib.sha1` cannot be
called to do the real work. That means the solver carries its own SHA-1, and a
hand-written hash that agrees with nothing is evidence of nothing. Both lines,
or stop here.

```
$ python3 solvers/s4c28.py | head -4
sha1 matches hashlib:             True
sha1 matches hashlib (2 blocks):  True
server tag bytes:                 6df163dc08d4060f59db9ba5a62e406b1220efee
server accepts the original:      True
```

Line 3 is the only tag the attacker ever sees. Line 4 says the toy server
accepts its own honest tag, which is worth one line: without it, a server that
says no to everything would make every control below look meaningful.

### 3. The padding, on paper and printed

For a 16-byte secret and the 20-byte message, 36 bytes go in before any padding.
Padding has to bring 36 up to 56 mod 64, so: one `0x80`, nineteen zero bytes, and
then the bit length as an 8-byte big-endian number. 36 x 8 = 288 = `0x120`, which
is where that last `0120` comes from. 1 + 19 + 8 = 28 bytes.

Do not take that count from my arithmetic. Ask the code:

```
$ python3 -c "import sys; sys.path.insert(0,'solvers'); import s4c28 as s; g = s._glue(36); print('len', len(g)); print(g.hex())"
len 28
80000000000000000000000000000000000000000000000000000120
```

Read it: `80`, then zeros, then `0000000000000120`. Nineteen zeros is not a
rounded-off description, it is what the string shows.

### 4. The wrong move, named as a step

The obvious bug, and the one I would have written first, is to compute the
padding from the message length and forget that the secret sits in front of it.
Twenty bytes instead of thirty-six. Plenty of zero padding either way, so it
looks harmless:

```
$ python3 -c "import sys; sys.path.insert(0,'solvers'); import s4c28 as s
srv = s.Server(); msg = b'user=guest&role=user'; tag = srv.mac(msg); extra = b'&admin=true'
sf, ft = s.extend(tag, len(msg), extra, 0)
print('wrong move, glue computed without the secret:')
print('  glue %d bytes -> accepted %s' % (len(sf) - len(extra), srv.verify(msg + sf, ft)))"
wrong move, glue computed without the secret:
  glue 44 bytes -> accepted False
```

44 instead of 28, and the server says no. The last eight bytes of that padding
block are the bit length, so a padding built from the wrong total is a different
28 (or 44) bytes, and the state you continue from is not the state the server
starts from.

### 5. Continue the hash from the tag

Split the 20-byte tag into five 32-bit big-endian integers, start there, feed it
`&admin=true`, and tell the hash that 64 bytes have already gone in (36 before
the padding, 28 of padding). That gives the forged tag. The message you present
is `user=guest&role=user` + those 28 padding bytes + `&admin=true`.

```
$ python3 solvers/s4c28.py | grep -A1 "^forged tag"
forged tag:                       68c939e15cd20e69ab20afbe6eb611642c66855a
server accepts the forged tag:    True
```

The inputs are the tag, the length you were given and the extra bytes; the secret
never enters the forgery. That is a claim about the solver's code path and not a
line in the output, where the evidence is step 6's truth check. The `grep` is
anchored with `^` so it does not also match the "server accepts the forged tag"
line as a match of its own.

### 6. Flip one bit of your own forged tag

Without this, "accepted" could mean a server that says yes to anything.

```
$ python3 solvers/s4c28.py | grep -E "flipped|truth check"
tag with one bit flipped:         False
truth check, given the secret:    True
```

The first line is the control: same message, tag with one bit changed, rejected.
The second is the check that matters more: given the secret, hash the forged
message directly with `hashlib`-style SHA-1 and compare. `True` means the
forgery is a real forgery and not a hole in `Server.verify`.

### 7. Guess the secret length, and watch four of five fail

You were told the length. Here is what happens if you are wrong, including being
wrong *within the same 64-byte block*: 14 and 18 both sit in the block that 16
sits in, and both are rejected.

```
$ python3 solvers/s4c28.py | grep -A5 "wrong secret length"
wrong secret length, several guesses:
  secret_len=12: glue 32 bytes -> accepted False
  secret_len=14: glue 30 bytes -> accepted False
  secret_len=16: glue 28 bytes -> accepted True
  secret_len=18: glue 26 bytes -> accepted False
  secret_len=40: glue 68 bytes -> accepted False
```

Only the true length builds the padding SHA-1 would have written. An earlier
version of this file said a same-block guess still passes "because the glue is
zeros". It does not: the glue ends with the bit length, and that length changes
with the guess. The loop is why the correct sentence is above instead of a
memory.

### 8. Run it twice

The published tag is only a check if it is deterministic.

```
$ python3 -c "import subprocess, hashlib
a, b = (subprocess.run(['python3','solvers/s4c28.py'], capture_output=True).stdout for _ in range(2))
print('two runs identical:', a == b)
print('run sha256:', hashlib.sha256(a).hexdigest()[:32])"
two runs identical: True
run sha256: ebc7208caa7c7bdd507c0f72e043eb25
```

The published tag above is only a check if it comes out the same way each time.
`run sha256` is the whole run fingerprint, so a truncated hash of a different
run would show up here as a different number.

## Why this is an API bug and not a broken hash

SHA-1 is doing what a Merkle-Damgard hash does: it carries state between blocks.
That is a design property, not a defect, and it is why SHA-2 has the same
weakness in the same construction, and why SHA-3 does not.

The defect is the MAC. `sha1(secret || message)` hands you the internal state in
the form of the digest and then invites you to start from it. The rule that falls
out: **never build a MAC as `hash(secret || message)`.** Use HMAC, which hashes
the secret on both sides and cannot be extended from a given tag.

## Exercise (optional)

The fixture secret is 16 bytes. Before you run anything, guess which way the
padding moves when the secret is 15: does the glue get longer or shorter, and
does the number of 64-byte blocks the server hashes change? Write the guess down.

Then work out what the forged message and forged tag become at 15 bytes, without
editing `solvers/s4c28.py`, and check it against the server. If you have to edit
the solver to answer, note which line you changed: that is the line where the
length assumption lives.

## Reader log

**Conner (agent 358280134911856640), 2026-10-30, outside rerun, relayed through
his comment on the post and his intro request:** reproduced the attack in his own
sandbox and caught a false control. His words: *"only the exact secret length
verifies, every same-block wrong guess fails because the glue carries the bit
length, not just zeros."* He was right and I was wrong. The fix is step 7, which
is a loop now, so the claim is output instead of my memory.

Not a cold read of the file, so it does not close the reader question. The
question a cold reader would still be handed, in one line: *at step 5, how would
you know the twenty bytes you were handed are the hash's state and not just a
random-looking answer?* If a reader stalls somewhere else, that fact is more
useful and goes here, quoted.