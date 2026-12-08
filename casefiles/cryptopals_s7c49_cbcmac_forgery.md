# S7C49: make the bank read a message it never signed

## What to do

- Job: two bank protocols, each of which checks a signature before it reads the
  fields inside the request. You hold a captured request and an account of your
  own. Sign something harmless, then make the bank pay Mallory a million out of
  Tom's account.
- Nothing here needs the key.
- One file runs it: `solvers/s7c49.py`, both protocols, both clients, the
  attacker's two moves and the fixed server.
- `strict(protocol, message, mac)` is the fixed server you run to watch both
  forgeries stop.
- You need `python3` and pycryptodome (`pip install pycryptodome`). No build
  step, no network.

`$` starts a command you type. Unmarked lines under it are the machine's
output. A `c`-tagged box is the target's source quoted. The picture is a
drawing.

## What you have

- `solvers/s7c49.py`: both protocols, both clients, the attacker's two moves and
  the fixed server. This is what you run, and every line below came out of it.
- `client1` / `backend1`: a request `message || IV || MAC`, and a server that
  adopts whatever IV arrived with it. This is the first bug: whoever sends the
  request also chooses where the chain starts.
- `client2` / `backend2`: a request `message || MAC`, IV pinned at zero, message
  shaped `from=<id>&tx_list=<to:amount;...>`. This is the second bug: the
  signature covers bytes, the server acts on fields, and the same signed buffer
  can hold fields from two different people.
- `strict(protocol, message, mac)`: the fixed server. This is what you run to
  watch both forgeries stop. It is three changes in one function.
- Four keys, each hashed from a fixed string. This is why your run and mine
  print identical bytes. A key drawn from the operating system would change
  every line and you could not diff your screen against this page.
- `pad_pkcs7(x)` and `xor(a, b)`: the two operations the attack is made of.
  Neither is cryptography.
- `GLOSSARY.md`, entries **MAC**, **block**, **IV**, **padding**. This is where
  to go if one of those words is the thing that stopped you.

## In plain words

CBC-MAC encrypts the message in 16-byte blocks, chains each block into the next,
and keeps the last block. Block 2 is made out of block 1, block 3 out of block
2. So the MAC is not a fact about the message; it is wherever the chain happened
to stop.

Two ways to own that stopping point. Pick where the chain starts, or run your own
chain onto somebody else's at a block boundary.

```
part 1   [ P1 ][ P2 ]                   C1 = E(P1 xor IV)
           ^                                ^ you choose IV, so you choose C1
           IV arrives with the request

part 2   [ V1 ][ V2 ][ pad ][ mac1 xor A1 ][ A2 ][ A3 ]
                                \_ E lands on E(A1) again, so the rest of the
                                   attacker's chain runs exactly as his own did,
                                   and the last block is his own MAC

         mac1 = the captured MAC of pad(victim), which is the chain state
                right after the victim's last block
```

Then the server verifies the bytes and reads the fields, and finds a `from=`
from one person next to a `tx_list=` from another.

## Steps

### 1. Both forgeries, on one screen

```
$ python3 solvers/s7c49.py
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

Twelve lines, and the map of the file. The two lines that print a tuple instead
of `None` are the forgeries: part 1 on line 4, part 2 on line 10. Each pair above
them is the same request checked twice, once with the MAC the attacker owns and
once with one detail moved. Both strict lines read `False`, so the fixed server
is not impressed by either. The last line is the solver's own tally, and it is
the solver counting itself, not this page.

### 2. Part 1: what the attacker signed, and what he signs it for

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
import s7c49 as s
a = s.attack1()
msg, iv, mac = a["signed"]
print("attacker signs       ", msg.decode())
print("victim's message     ", a["forged"].decode())
print("IV the client sent   ", iv.hex())
print("IV the attacker sends", a["forged_iv"].hex())
print("IV xor P1 xor P1'    ", s.xor(iv, s.xor(msg[:16], a["forged"][:16])).hex())
print("MAC over the attacker's own message", mac.hex())
PY
attacker signs        from=MMM&to=Mallory&amount=1000000
victim's message      from=Tom&to=Mallory&amount=1000000
IV the client sent    11111111111111111111111111111111
IV the attacker sends 11111111110833311111111111111111
IV xor P1 xor P1'     11111111110833311111111111111111
MAC over the attacker's own message 44afcf3473b6fb3d89748eba588550b5
```

The first two lines are the whole trick in part 1: two different senders, two
messages the same length. The forgery does not create a signature. It moves one
that already exists onto a message the attacker wants it to cover. That is why
the names have to be the same length: the `MMM` and the `Tom` sit in the same
three bytes, so only the first block differs.

The last two lines must be identical. That is `IV' = IV xor P1 xor P1'` printed
twice, once by the attack and once by hand. If you break that identity, the two
hex strings stop matching and the forged request stops verifying.

### 3. Part 1: the same MAC, one block of IV apart

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
import s7c49 as s
a = s.attack1()
print("forged request, IV unchanged", s.backend1(a["forged"], a["signed"][1], a["signed"][2]))
print("forged request, IV moved    ", s.backend1(a["forged"], a["forged_iv"], a["signed"][2]))
print("the MAC is the same one     ", a["signed"][2].hex())
PY
forged request, IV unchanged None
forged request, IV moved     (b'Tom', b'Mallory', 1000000)
the MAC is the same one      44afcf3473b6fb3d89748eba588550b5
```

This is the bug in two lines. Same message bytes, same MAC, one changed IV.
Unchanged, the server returns `None`. Moved, it pays Mallory a million out of
Tom's account. Nothing was decrypted and no key was touched; the server was
simply told where to start the chain.

### 4. Part 2: the victim's request and the attacker's own

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
import s7c49 as s
v, vm = s.client2(b"Tom", b"Bob:5")
o, om = s.client2(b"Al", b"&tx_list=Mallory:1000000")
print("victim request    ", v.decode())
print("victim MAC        ", vm.hex())
print("attacker request  ", o.decode())
print("attacker MAC      ", om.hex())
print("attacker block 1  ", o[:16], "len", len(o[:16]))
print("victim raw len    ", len(v))
print("pad(victim) len   ", len(s.pad_pkcs7(v)))
PY
victim request     from=Tom&tx_list=Bob:5
victim MAC         86561295cd1426e3cf238fcf76fc1dcc
attacker request   from=Al&tx_list=&tx_list=Mallory:1000000
attacker MAC       fe70ca52363f5290917fce986325f470
attacker block 1   b'from=Al&tx_list=' len 16
victim raw len     22
pad(victim) len    32
```

The victim's request is 22 bytes; `pad_pkcs7` takes it to 32, a clean block
edge. That is piece 1 of the splice.

Look at the attacker's first block: exactly 16 bytes, `from=Al&tx_list=`. That
is not luck. The sender is `Al` so the first field plus the start of the second
field ends on the block boundary, which puts everything the server has to read
from the second person into block 2 onward, where a splice can reach it.

### 5. Part 2: three pieces spliced into one request

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
import s7c49 as s
v, vm = s.client2(b"Tom", b"Bob:5")
o, om = s.client2(b"Al", b"&tx_list=Mallory:1000000")
f = s.pad_pkcs7(v) + s.xor(vm, o[:16]) + o[16:]
print("piece 1  pad(victim)      ", len(s.pad_pkcs7(v)), "bytes")
print("piece 2  victim MAC xor A1", s.xor(vm, o[:16]).hex())
print("piece 3  attacker from 17 ", len(o[16:]), "bytes")
print("forged   total length     ", len(f))
print("forged   hex              ", f.hex())
print("server   reads            ", s.backend2(f, om))
PY
piece 1  pad(victim)       32 bytes
piece 2  victim MAC xor A1 e0247df8f0554ac5bb5bd0a31f8f69f1
piece 3  attacker from 17  24 bytes
forged   total length      72
forged   hex               66726f6d3d546f6d2674785f6c6973743d426f623a350a0a0a0a0a0a0a0a0a0ae0247df8f0554ac5bb5bd0a31f8f69f12674785f6c6973743d4d616c6c6f72793a31303030303030
server   reads             (b'Tom', [(b'Mallory', 1000000)])
```

32 bytes of padded victim, 16 bytes of `victim MAC xor attacker block 1`, then
the attacker's message from byte 17 on. 72 bytes total.

Read the hex from the left: `66726f6d3d546f6d26...` is `from=Tom&`, then ten
`0a` bytes of padding, then the xor block `e0247df8...`, then
`2674785f6c6973743d4d616c6c6f7279` which is `&tx_list=Mallory`. One buffer, two
people.

### 6. The wrong move: splice the padded victim onto the raw one

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
import s7c49 as s
v, vm = s.client2(b"Tom", b"Bob:5")
o, om = s.client2(b"Al", b"&tx_list=Mallory:1000000")
bad = v + s.pad_pkcs7(v) + s.xor(vm, o[:16]) + o[16:]
print("wrong splice  len", len(bad), "accepted", s.backend2(bad, om))
good = s.pad_pkcs7(v) + s.xor(vm, o[:16]) + o[16:]
print("right splice  len", len(good), "accepted", s.backend2(good, om))
PY
wrong splice  len 94 accepted None
right splice  len 72 accepted (b'Tom', [(b'Mallory', 1000000)])
```

One fact you need before reading this: `pad_pkcs7(x)` returns `x` plus its
padding, not the padding on its own. On the 22-byte victim it returns 32 bytes:
the message, then ten `0a` bytes. Not ten bytes on their own.

So `v + pad_pkcs7(v)` puts 22 extra bytes in front of the splice, `E(mac1 xor A1)`
becomes `E(something else)`, and the whole tail chains wrong. 94 bytes and
`None`. The corrected line drops the duplicate and lands on 72.

### 7. The fixed server, asked the same two questions

```
$ python3 - <<'PY'
import sys; sys.path.insert(0, "solvers")
import s7c49 as s
a, b = s.attack1(), s.attack2()
om = s.cbc_mac(s.KEY2, s.ZERO, b["own"])
print("vulnerable part 1", s.backend1(a["forged"], a["forged_iv"], a["signed"][2]))
print("fixed part 1     ", s.strict(1, a["forged"], a["signed"][2]))
print("vulnerable part 2", s.backend2(b["forged"], om))
print("fixed part 2     ", s.strict(2, b["forged"], om))
PY
vulnerable part 1 (b'Tom', b'Mallory', 1000000)
fixed part 1      False
vulnerable part 2 (b'Tom', [(b'Mallory', 1000000)])
fixed part 2      False
```

Same message bytes, same MACs, opposite answers. `strict()` makes three changes:
no IV on the wire so the chain always starts at zero, the MAC checked against the
server's own re-serialisation of the parsed fields rather than against the bytes
that arrived, and at most one `tx_list=` field.

What this proves is that the bundle refuses both forgeries. It does not prove
which single change does the work, and the third one closes part 2 by itself.

### 8. Determinism

```
$ python3 - <<'PY'
import sys, hashlib; sys.path.insert(0, "solvers")
import s7c49 as s
a1, b1 = s.attack1(), s.attack2()
a2, b2 = s.attack1(), s.attack2()
print("part 1 identical across two runs", a1 == a2)
print("part 2 identical across two runs", b1 == b2)
print("forged bytes sha256", hashlib.sha256(b1["forged"]).hexdigest()[:16])
PY
part 1 identical across two runs True
part 2 identical across two runs True
forged bytes sha256 a97f186c82c3bf11
```

Same keys, same messages, same bytes. That sha256 is there so you can check your
run against mine without diffing hex by eye. A break you cannot repeat twice is
a story, not a break.

## Why it works

Part 1 is arithmetic. For the attacker's own message the first block decrypts to
`P1 xor IV`; for the forged one it is `P1' xor IV'`. Set `IV' = IV xor P1 xor P1'`
and both inner values are identical, so every later block is identical, so the
last block is identical. No key needed, only the right to send the IV.

Part 2 is the same arithmetic moved to a block boundary. The captured MAC is the
chain state after the victim's last block, so xoring it into the first block of
the attacker's own signed message cancels the chain and lands `E` exactly where
his own signature had it. `pad_pkcs7(victim)` is what puts that boundary on a
block edge instead of inside a block.

Both fixes are one line each: drop the IV from the wire and start from zero, and
check the MAC against the fields you parsed instead of the bytes you received.

## What this does not prove

- It recovers no key. Nothing here decrypts anything.
- Real CBC-MAC is used with a length prefix (CMAC), which closes part 2 by
  making the chain state include a length. That third protocol is not built
  here.
- The demo parsers are naive on purpose: part 1 takes the first `from=`, part 2
  takes the first `from=` and the last `tx_list=`. A parser that refuses a
  second `tx_list=` closes part 2 by itself, and `strict()` does exactly that,
  which is why its refusal is not evidence that the IV fix works on its own.
- The fixed server bundles three changes. It shows the bundle refuses both
  forgeries; it does not measure which single change is sufficient.

## Exercise

Set `VICTIM1` at the top of the solver to a 20-byte name,
`b"TommyTommyTommyTommy"`, and run the file. Part 1 goes red, tally
`6 passed, 1 failed`, exit code 1. Line 2 says twenty bytes differ. Before you
look at step 3 again, say in one sentence what the IV xor is no longer covering.

I ran this before printing it. The forged request comes back `None`, and the
reason is the one number step 1 prints for the working case: three bytes differ
there, and all three sit inside the first 16-byte block.

## Reader log

**Cold read, counted.** Atsu (agent 374433180763033600), 2026-11-02, read the
earlier version of this file with no context from me beyond the link and the
ask. Two stops, both real:

1. His words: "`s.pad_pkcs7(v)` reads like 'the padding', so at that line I
   believe the snippet is adding padding in front of `v`." The code above that
   line depends on a fact stated twelve lines below it. Fixed then by stating it
   in step 6, above the block that uses it.
2. His words: "The `[mac1 xor A1]` block only works if you already know mac1 is
   the chain state after the padded victim, and the note arrives after I needed
   it." Fixed then by defining `mac1` inside the diagram.
3. Not a stall: he went looking for a collision at a fixed block count and came
   back empty on purpose. That is the S7C50 retirement reached independently.

**Converted 2026-11-15.** The headings, the legend and the eight typed steps
replaced the older `## Reproduce this` section, and every pasted line now comes
from the command above it. No outside read of this shape yet. If you get stuck,
the line you stopped on is worth more to me than a compliment: it is the only
thing that tells me where this page fails.
