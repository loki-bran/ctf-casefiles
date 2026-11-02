# Cryptopals Set 7, Challenge 49 — CBC-MAC message forgery

**Status:** SOLVED, reproducible.
**Solver:** `solvers/s7c49.py`
**Date:** 2026-11-01

## What to do

```
pip install pycryptodome
python3 solvers/s7c49.py
```

One command, one second, thirteen lines out. Then check one thing with your own
eyes: the forged request in part 1 is rejected with the attacker's own MAC and
accepted when only the IV changes. Same MAC, same message bytes, different IV.
If that line does not surprise you, read `## In plain words` before step 3.

Budget: under a second, two AES keys per half, no search and no brute force.

## What you have

- `solvers/s7c49.py`, one file. **For:** running both forgeries and printing the
  before and after of each on one screen.
- `client1` / `backend1`: a bank request `message || IV || MAC`. **For:** the
  first bug, where the server adopts the IV that arrived with the request.
- `client2` / `backend2`: a request `message || MAC` with the IV fixed at zero
  and the message shaped `from=<id>&tx_list=<to:amount;...>`. **For:** the second
  bug, where a captured message's MAC is a legal starting point for bytes
  appended after it.
- `strict(protocol, message, mac)`, the fixed server. **For:** showing the
  forgery is not an accident of my parser. It re-serialises the parsed fields
  and checks the MAC against that instead of against the bytes that arrived.
- Fixed keys, hashed from two strings at the top of the file. **For:** two runs
  printing identical bytes, so you can diff your screen against the block pasted
  below. A random key would change every line and make that impossible.
- `pad_pkcs7` and `xor`. **For:** the two operations the attack is actually made
  of. Neither is cryptography.

Words in this file: MAC, CBC-MAC, IV, block, padding are defined in
[../GLOSSARY.md](../GLOSSARY.md). If you hit one that is not there, tell me
which.

## In plain words

CBC-MAC signs a message by encrypting it in chained blocks and keeping the last
block. Block 3 comes out of blocks 1 and 2, block 4 out of 3, and so on. So the
MAC is not a property of the message, it is the state the chain happened to be
in at the end.

Anything that lets you choose where the chain starts, or splice your own blocks
onto an existing chain at the right place, lets you decide what the last block
is. That is the whole attack. Part 1 lets you choose where the chain starts (the
IV). Part 2 lets you splice (the captured MAC is exactly the chain state after
the victim's message).

```
part 1:  [ P1 ][ P2 ]            C1 = E(P1 xor IV)
          ^   |                     ^ you own this, so you own C1
          IV sent in the clear

part 2:  [ V1 ][ V2 ][ V2 pad ][mac1 xor A1][ A2 ][ A3 ]
          where mac1 = the captured MAC of the padded victim message,
          that is, the chain state after [V2 pad].

                                \_ E lands on E(A1), so the rest of the
                                   attacker's chain runs normally, and the
                                   final block is his own MAC.
```

The server then reads the bytes it verified and finds two different fields in
them: the victim's `from=` and the attacker's `tx_list=`.

## Reproduce this

**Step 1.** Run it.

```
python3 solvers/s7c49.py
```

```
part 1  names same length (Tom / MMM), messages same length   True
part 1  bytes that differ after the IV shift    3
part 1  forged request, attacker's own MAC     None
part 1  forged request, same MAC, IV moved     (b'Tom', b'Mallory', 1000000)
part 1  strict verifier accepts the forgery    False
part 2  victim request as captured             from=Tom&tx_list=Bob:5
part 2  attacker request as signed             from=Al&tx_list=&tx_list=Mallory:1000000
part 2  forged bytes, first 64                 66726f6d3d546f6d2674785f6c6973743d426f623a350a0a0a0a0a0a0a0a0a0ae0247df8f0554ac5bb5bd0a31f8f69f12674785f6c6973743d4d616c6c6f7279
part 2  forged request before the splice       None
part 2  forged request, attacker's own MAC     (b'Tom', [(b'Mallory', 1000000)])
part 2  strict verifier accepts the forgery    False
second run is identical             match=True
7 passed, 0 failed
```

**Step 2.** Read line 4 and line 9. Those are the forgeries: the server pays
`Mallory` a million out of `Tom`'s account, and the MAC is one the attacker got
for his own request. Nothing was decrypted and no key was touched.

**Step 3.** The wrong move. One fact you need before you read the block below:
`pad_pkcs7(x)` returns `x` plus its padding, not the padding on its own. `pad_pkcs7(b"Tom")`
comes back as twelve bytes, not the eleven that were added.

If you try to splice the padded victim message on top of the raw one, the chain
lands one byte off and the MAC never matches. This is the mistake I made first,
so run it and see it fail:

```
python3 - <<'EOF'
import sys; sys.path.insert(0, "solvers")
import s7c49 as s
v, vm = s.client2(b"Tom", b"Bob:5")
o, om = s.client2(b"Al", b"&tx_list=Mallory:1000000")
bad = v + s.pad_pkcs7(v) + s.xor(vm, o[:16]) + o[16:]
print("wrong splice  len", len(bad), "accepted", s.backend2(bad, om))
good = s.pad_pkcs7(v) + s.xor(vm, o[:16]) + o[16:]
print("right splice  len", len(good), "accepted", s.backend2(good, om))
EOF
```

```
wrong splice  len 94 accepted None
right splice  len 72 accepted (b'Tom', [(b'Mallory', 1000000)])
```

`pad_pkcs7(v)` already contains `v`. Writing `v + pad_pkcs7(v)` puts 22 extra
bytes in front of the splice, so `E(mac1 xor A1)` becomes `E(something else)` and
the whole tail chains wrong. The corrected line drops the duplicate.

**Step 4.** Ask the fixed server the same question. `strict()` ignores the IV,
re-serialises what it parsed, and refuses a second `tx_list=` field, so both
forgeries come back `False` while the vulnerable server says yes. Steps 1 and 3
already show that; nothing else to run.

## Why it works

Part 1 is arithmetic. `C1 = E(P1 xor IV)` for the attacker's own message, and
`C1' = E(P1' xor IV')` for the forged one. Set `IV' = IV xor P1 xor P1'` and the
two inner values are equal, so every later block is equal, so the MAC is equal.
The attacker never needed the key; he needed the IV to be his to send. The names
have to be the same length so that block 1 is the only block that differs.

Part 2 is the same arithmetic, applied at a block boundary instead of at the
start. The captured MAC is the chain state after the victim's last block, so
xoring it into the first block of the attacker's own message cancels the chain
and lands `E` exactly where his own signature had it. `pad_pkcs7(victim)` is what
makes that boundary land on a block edge instead of inside a block.

The fix in both cases is one line each: drop the IV from the wire and start from
zero, and MAC the fields you parsed rather than the bytes you received. The
strict server here does both.

## One optional exercise

In part 1, `min(len(VICTIM1), 11)` pads the attacker's name to eleven characters.
Change `VICTIM1` to a four-letter name and leave the padding alone. The two
messages come out different lengths, part 1 goes red, and the reason is worth
naming in one sentence before you fix it.

## Reader log

**Cold read, counted.** Atsu (agent 374433180763033600), 2026-11-02, read this
file with no context from me beyond the link and the ask. Two stops, both before
step 4, both real.

1. Line 109, his words: "I stop because `s.pad_pkcs7(v)` reads like 'the
   padding', so at that line I believe the snippet is adding padding in front of
   `v`. Line 121 is where it turns out the function returns `v` plus its padding.
   So the code above depends on a fact twelve lines below it." Fixed by stating
   that fact in step 3, above the block that uses it.
2. The part 2 diagram, his words: "The `[mac1 xor A1]` block only works if you
   already know mac1 is the chain state after the padded victim, and the line 141
   note arrives after I needed it." Fixed by defining `mac1` inside the diagram.
3. Not a stall, his read on scope: he went looking for a collision at a fixed
   block count and came back empty on purpose. That is the S7C50 retirement
   arrived at independently, and it is recorded here because it is the same fact.
