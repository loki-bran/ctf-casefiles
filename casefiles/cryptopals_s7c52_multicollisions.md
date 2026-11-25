# Cryptopals Set 7, Challenge 52 — a 16-bit hash, and 65,536 messages that all land on one value

**Status:** SOLVED, reproducible. Six commands, the longest of them about 23
seconds on the box this was written on. The counters the run prints are
compression calls, not wall-clock, so a slower machine prints the same numbers.

## What to do

About 20 minutes of reading, then six short commands, or one.

Build a hash that is bad on purpose: 16 bits of output, AES as the block
compression, and the state used as the cipher key.

- Question 1: produce 2^16 = 65,536 different messages that all hash to one 16-bit value, and count what the search cost. A count near 65,536 per hit means you did it the slow way; the box at step 3 prints what this run actually spent for its sixteen forks.
- Question 2: take a second hash at 32 bits and find two of those 65,536 messages that collide under both at once, then compare the real bill with the 2^24 the joined pair is supposed to cost.
- Step 2 is the dead end, on purpose: hunting one fixed target instead of a pair.
- Step 3 is question 1. Step 4 re-hashes all 65,536 of them one at a time, so "they share a value" is measured, not implied by the forks.
- Step 5 is question 2. Its first printed line says how many collisions the pool should hand you, so read that line before you read the hit.
- Run one step per command (`python3 solvers/s7c52.py 3`) for exactly the box under it, or the whole solver once (`python3 solvers/s7c52.py`) for the same lines in order plus one count at the bottom.
- Install once: `pip install pycryptodome`. Nothing else.
- The exercise at the end changes one number and asks you to predict the line before you run it.

Reading the boxes:

- `$` starts a command you type.
- Unmarked lines under it are the machine's output.
- A `c`-tagged box is the target's source quoted.
- The picture is a drawing.

Hold this in your head: a hash that walks block by block can be made to
*stand still* at each step for the price of a coincidence, and one coincidence
per step multiplies into 2^n routes with the same ending.

## What you have

- `solvers/s7c52.py` — the hash, the pair search, the enumeration, the
  cascade, and a counter on every compression call. Each step is a function
  with its own command (`python3 solvers/s7c52.py 5`), so the box under a step
  is one command and its whole output, not a slice cut from a longer log. This
  is what you run.
- `casefiles/cryptopals_s7c52_multicollisions.md` — this file. This is what you
  compare the run against.
- Python 3, a terminal, and `pycryptodome`. If "terminal" is the word that
  stopped you: [GLOSSARY.md](../GLOSSARY.md), entry **Terminal**.
- Two glossary entries if the words are new: **Compression function** and
  **Birthday bound**. You need both at step 3, and the second one is the whole
  reason the pair search is cheap.
- `part1()` in the same file. **For:** the pool that steps 3, 4 and 5 all
  read. It is built once per process, which is why step 4 starts by paying for
  the pairs again when you run it alone.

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

Each step heading below is a heading the solver prints, so a box and a line in
your own run can be matched by its number.

**[1] the hash**

```
$ python3 solvers/s7c52.py 1
[1] the hash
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
$ python3 solvers/s7c52.py 2
[2] the wrong move: hunt one fixed target instead of a pair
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

**[3] question 1: 2^16 messages on one state**

```
$ python3 solvers/s7c52.py 3
[3] part 1: 2^16 messages, all on one 16-bit state
  16 colliding pairs in 4016 compression calls (2^16 blocks would be 65536)
  ok   every pair lands on the same state: True
  ok   the chain ends on the shared state above: True
  state after 16 slots: 0xad31
  ok   65536 messages, pairwise distinct: True
```

The count question 1 asks for is the second line: 4,016 calls for sixteen
forks. The slow way would be 65,536 calls for one message, and sixteen forks
worth of messages is 65,536 of them.

Then the forks are re-walked one pair at a time with a fresh hash, so "every
pair lands on the same state" is a measurement of the stored blocks, not a
memory of what the search believed. The chain ends on `0xad31` and 65,536
distinct messages come out of it — distinct matters, because an enumeration
that returned the same message 65,536 times would satisfy every other line.

**[4] the second run, and the value they share**

This is the slow command of the six: it hashes 65,536 messages of 256 bytes
twice. About 23 seconds on the box this was written on.

```
$ python3 solvers/s7c52.py 4
[4] the second run, and the value they share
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
  change of run, not a change of the method. The block stream is
  `sha256(seed || counter)`, not the `random` module, precisely so two machines
  agree.

Note `0xad31` in step 3 and `0xdb8f` here are different numbers on purpose.
`0xad31` is the state after the 16 message slots. The padding block is the
same for all 65,536 messages (they are all the same length), so it carries
`0xad31` through one more encryption to `0xdb8f`. Two numbers, one per layer.

**[5] question 2: the cascade, and the bill**

```
$ python3 solvers/s7c52.py 5
[5] part 2: cascade f (16 bits) with g (32 bits), billed at 2^24
  pool of 2^17 routes: expected g-collisions C(n,2)/2^32 = 2.00
  chance of at least one, Poisson estimate: 0.86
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

This run took 337,726. The first two lines are the debt it was working
against, and they are two different sentences: 2^17 routes in the pool give
C(2^17,2)/2^32 = 2.00 expected 32-bit collisions, and a pool that size comes
back empty about one time in seven (the Poisson estimate, 0.86). So a hit is
owed, not lucky, but a single seed can still lose that one-in-seven draw. At
16 slots the same two lines print 0.50 and 0.39, which is a coin flip and not
a demonstration, so the solver builds one more slot on purpose. Then it built
17 forks in the cheap hash (6,988 calls), walked that pool once while carrying
the 32-bit state too, and stopped the first time the 32-bit state repeated
(163,361 g calls).

Three details that keep this honest:

- `differ in 9 of 17 slots` — the two messages are genuinely different, so the
  collision is not the same message compared with itself.
- `both really come from the 2^17 pool` — the two messages are members of the
  cheap hash's colliding set, so the 32-bit collision was not hunted
  separately and then bolted on. That is the point: the second hash's
  collision is a *free rider* on the first hash's work, because the pool was
  already exponentially large.
- the expected count is printed before the search, and it comes from the pool
  size, not from the result. A different seed can still miss; the two banner
  lines tell you what the miss would mean, in advance.

This is Joux's attack, published in 2004. The file names it down here, after
you have seen it work, on purpose: a title that names the method does half of
the thinking for the reader (a correction that came from an outside read of an
earlier file).

**[6] the floor**

```
$ python3 solvers/s7c52.py 6
[6] the floor
  A plain 48-bit birthday search asks 16 million messages to pair off.
  2^17 messages already pair off under the cheap hash, so the second
  hash only has to be checked against a pool that is already the size
  of a 32-bit birthday search. Joining two hashes does not add their
  strength; it gives the attacker the cheaper hash's discount on both.
```

Run `python3 solvers/s7c52.py` with no argument and you get the same six
sections in order and one count at the end, `10 passed, 0 failed`; that count
belongs to the whole run, which is why no single step prints one.

## Exercise

Before you change anything, answer this: with the pool at 16 slots instead of
17, what should the two banner lines print — the expected count and the chance
of at least one — and does a hit become likely, unlikely, or a toss-up?

Then edit `step5()` in `solvers/s7c52.py`: change `colliding_pairs(f2, 17, b"s7c52/part2")`
so the slot count is 16 and the seed ends in a word of your own, for example
`colliding_pairs(f2, 16, b"s7c52/part2/try1")`. Run `python3 solvers/s7c52.py 5`
once per seed and record how many seeds print a g-collision.

What I got, so you have something to disagree with: with 16 slots the banners
print `0.50` and `0.39`. The unchanged seed then misses the pool — `no
g-collision in the pool after 131070 g calls` — while the seed ending `try1`
finds one at 114,727 g calls, between messages 5128 and 57359. Two seeds is
not a distribution; that is the point of you running more of them. The banners
are the same formula as step 5's first two lines, so the number that prints is
the number the pool earns, not a number this file typed.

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
  With a 16-slot pool, the expected number of 32-bit collisions is 0.50, so a
  single seed can miss. This run used 17 slots on purpose.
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