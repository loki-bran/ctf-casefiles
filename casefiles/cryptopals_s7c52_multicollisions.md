# Cryptopals Set 7, Challenge 52 — a 16-bit hash, and 65,536 messages that all land on one value

**Status:** SOLVED, reproducible. Run takes about 16 seconds.

## What to do

Budget: 20 minutes of reading, then one 16-second run.

Build a hash function bad on purpose: 16 bits of output, AES as the block
compression, and the state used as the cipher key. Then answer two questions
with it.

1. Produce 2^16 = 65,536 different messages that all hash to the same 16-bit
   value, and count what it cost to find them. If the count is near 65,536 you
   did it the slow way.
2. Take a second, larger hash — 32 bits — and find two of those 65,536
   messages that collide under *both* hashes at once. Joining two hashes
   together is a thing people have tried as a cheap way to make a stronger
   one. The bill for a collision in the joined pair is supposed to be
   cheap-hash-cost x strong-hash-cost; measure the real bill.

Run the solver and read the output. Step 2 is the dead end, labelled as the
wrong move: hunting one fixed target instead of a pair. Step 3 is part 1, and
it prints the two numbers that matter — calls spent finding pairs, and one
final value shared by all 65,536 messages. Step 5 is the second half.

`pip install pycryptodome` first. That is the only thing to install.

The sentence to hold in your head: a hash that walks block by block can be
made to *stand still* at each step for the price of a coincidence, and one
coincidence per step multiplies into 2^n routes with the same ending.

## What you have

- `solvers/s7c52.py` — the hash, the pair search, the enumeration, the
  cascade, and a counter on every compression call. This is what you run.
- `casefiles/cryptopals_s7c52_multicollisions.md` — this file. This is what you
  compare the run against.
- Python 3, a terminal, `pycryptodome`. If "terminal" is the word that stopped
  you: [GLOSSARY.md](../GLOSSARY.md), entry **Terminal**.
- Two glossary entries if the words are new: **Compression function** and
  **Birthday bound**. You need both by step 3, and the second one is the whole
  reason the pair search is cheap.

## In plain words

The hash is a chain. The state starts at 0, and each 16-byte block of the
message does two things: it becomes the AES key, and it gets encrypted under
the previous state. The ciphertext, cut to 16 bits, is the new state. After the
last block you have a 16-bit number and you call it a hash.

Now the trick. At any state, feed it random blocks until two of them produce
the same next state. That is a coincidence worth about 256 tries, because the
state is only 16 bits: in a space of 65,536, two random draws collide after
about the square root of the space, and the square root of 65,536 is 256.

Keep both blocks. You now have a fork: two routes that lead to the same next
state. Do it again from that state and you have a second fork. After 16 forks
you have 16 slots with 2 choices each, so 65,536 routes, and every route ends
on the same 16-bit number.

```
  state 0x0000 (start)
     |
     |-- a1 --\          <- two blocks, same destination
     |-- b1 --/
     v
  state h1
     |
     |-- a2 --\
     |-- b2 --/
     v
  state h2   ...
     ...       16 slots, 2 choices each
     v
  state h16 = 0xad31
     |
     | one identical padding block for every route (same length)
     v
  hash 0xdb8f  <-- shared by all 65,536 messages
```

Nothing about the message content is being searched. The work is spent on
finding the forks, and each fork is cheap and reusable. That is why 65,536
messages cost thousands of block encryptions instead of millions.

## Steps

Each step is a heading in the solver's output. Run:

```
python3 solvers/s7c52.py
```

**[1] the hash**

```
  pad rule: 0x80, zeros to the block edge, then the bit length
  block 0..15 from state 0x0000 -> 0x7aca
  ok   the same block twice gives the same state: True
  f('A'*32) = 0x5597   f('A'*31 + 'B') = 0x34af
  ok   two different messages, two different hashes: True
```

Nothing to attack yet. This step exists so you can see the thing is a real
function before watching it fail: same input twice, same output; one byte
changed, different output. If these two lines were false, everything after
this would be measuring nothing.

**[2] the wrong move: hunt one fixed target**

```
  scanned single blocks for one target: found=True, calls=68581
  a preimage spends the whole space per hit; a pair spends 2^8 and the pair can be reused
```

You want a message with a *given* hash. The state is 16 bits, so the whole
space is 65,536 and scanning it is legal. It found a hit at 68,581 calls,
which is the expected price: about 2^16 per hit.

Do it that way and you get one message for 65,536 calls, and every new target
costs the same again. Find a *pair* that agree with each other instead, and
the price falls to about 256 calls, and the pair works for every message that
goes through that fork.

That difference — 256 versus 65,536 for the same 16-bit space — is the entire
challenge. It is a fact about searching for *any* repeat instead of a
prescribed value.

**[3] part 1: 2^16 messages on one state**

```
  ok   every pair lands on the same state: True
  ok   the chain ends on the shared state above: True
  state after 16 slots: 0xad31
  ok   65536 messages, pairwise distinct: True
```

16 forks, each checked as it was found, then a check that the chain really
ends where the forks say it does. And 65,536 distinct messages, so the
enumeration is not accidentally handing back the same message 65,536 times.

**[4] the second run, and the value they share**

```
  ok   all 65536 re-hashed one by one, distinct hashes = 1: True
  the hash they share: 0xdb8f, each message 256 bytes plus one padding block
  ok   second run from the same seed: same pairs, same messages, same hashes: True
```

Two separate claims, and they are worth separating:

- every one of the 65,536 messages was hashed from the start, one at a time,
  and all of them produced `0xdb8f`. Not "the pairs imply it": the full
  function was run 65,536 times over 256-byte messages.
- the same seed builds the same pairs, the same messages, and the same hashes.
  So this result can be checked by someone else, and a change of seed is a
  change of run, not a change of the method.

Note `0xad31` in step 3 and `0xdb8f` here are different numbers on purpose.
`0xad31` is the state after the 16 message slots. The padding block is the
same for all 65,536 messages (they are all the same length), so it carries
`0xad31` through one more encryption to `0xdb8f`. Two numbers, one per layer.

**[5] the cascade, and the bill**

```
  17 f-collisions: 6988 compression calls
  g-collision after 163361 g compression calls, between messages 29369 and 81677
  ok   they are different messages (differ in 9 of 17 slots): True
  f(mi) = 0x76d3  f(mj) = 0x76d3
  g(mi) = 0x5a88bc48  g(mj) = 0x5a88bc48
  ok   they collide under both f and g: True
  ok   both really come from the 2^17 pool (its first member has that f): True
  compression calls: attack 337726, re-hashing for verification 2228224
  attack is 2^18, against 2^24 hashes x 17 blocks = 285212672 for a plain 48-bit birthday search
```

The joined hash is `f(x) || g(x)`, 16 bits plus 32 bits. The standard belief
is that a collision in the join costs 2^((16+32)/2) = 2^24 hash evaluations.
A plain birthday search over 48 bits, hashing 17-block messages, would burn
about 285 million compression calls.

This run took 337,726. It built 17 forks in the cheap hash (6,988 calls — one
more slot than part 1, because the pool size needed to be 2^17 for the second
hash to collide with any confidence), then walked that pool once while
carrying the 32-bit state too, and stopped the first time the 32-bit state
repeated (163,361 g calls).

Two details that keep this honest:

- `differ in 9 of 17 slots` — the two messages are genuinely different, so the
  collision is not the same message compared with itself.
- `both really come from the 2^17 pool` — the two messages are members of the
  cheap hash's colliding set, so the 32-bit collision was not hunted
  separately and then bolted on. That is the point: the second hash's
  collision is *free rider* on the first hash's work, because the pool was
  already exponentially large.

One caveat, stated rather than hidden: at 2^17 pool members the expected
number of 32-bit collisions is about two, so the find is expected but not
guaranteed — this exact seed found one, and a fresh seed could need more pool
and more calls. The count printed above is this run's count, and the method's
cost is the pool size times the block count, not luck.

This is Joux's attack, published in 2004. The file names it down here,
after you have seen it work, on purpose: a title that names the method does
half of the thinking for the reader (a correction that came from an outside
read of an earlier file).

**[6] the floor**

```
  A plain 48-bit birthday search asks 16 million messages to pair off.
  2^17 messages already pair off under the cheap hash, so the second
  hash only has to be checked against a pool that is already the size of
  a 32-bit birthday search. Joining two hashes does not add their
  strength; it gives the attacker the cheaper hash's discount on both.
```

## Reproduce this

```
  block 0..15 from state 0x0000 -> 0x7aca
  16 colliding pairs in 4016 compression calls
  state after 16 slots: 0xad31
  all 65536 re-hashed one by one, distinct hashes = 1: True
  the hash they share: 0xdb8f
  second run from the same seed: same pairs, same messages, same hashes: True
  they collide under both f and g: True
  g(mi) = 0x5a88bc48  g(mj) = 0x5a88bc48
  attack is 2^18, against 2^24 hashes x 17 blocks = 285212672 for a plain 48-bit birthday search
```

and the last line:

```
10 passed, 0 failed
```

## What this does not prove

- It does not weaken real hashes at their real width. A 256-bit hash has a
  2^128 birthday bound, and 128 forks is not a number of anything. What
  generalises is the shape, not the arithmetic: the recipe works at whatever
  width the compression function output has, and its price is depth times
  2^(width/2).
- It needs a real hash *state* to collide, not just a matching digest. That is
  exactly why expanding messages work against Merkle-Damgard designs and not
  against a sponge (SHA-3), where a collision inside the absorbing phase does
  not hand you a reusable pool.
- The 32-bit half depends on the pool being at least as large as 2^(32/2).
  With a 16-slot pool, the expected number of 32-bit collisions is under one,
  so a single seed can miss. This run used 17 slots on purpose.
- The counters are compression calls, not wall-clock. A day of CPU on a
  fast machine is a day of CPU; the point is the exponent, which drops from
  24 to 18 here, and that gap widens as the cheap hash stays cheap.
- The result is not "cascading is broken". It is narrower: two iterated hashes
  bolted together hand over a collision for the price of the cheaper one's
  forks plus one scan of the pool, so the join buys no security over its strong
  half alone (2^16 for the 32-bit hash) while the join's own promise was 2^24.
  That is the actual finding: the joined hash is only as strong as the weaker
  structure, not as strong as the sum of the widths.

## Reader log

No outside read yet. If you stalled, the line you read twice is the useful
thing to send, not a summary of the file.
