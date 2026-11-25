#!/usr/bin/env python3
"""Cryptopals Set 7 / Challenge 52 -- iterated hash function multicollisions.

    pip install pycryptodome
    python3 solvers/s7c52.py

Two questions, one machine:

  1. A 16-bit Merkle-Damgard hash built out of AES. Can I produce 2^16
     messages that ALL hash to the same 16-bit value, and is the work
     somewhere near 16 * 2^8 block encryptions instead of 2^16?

  2. Cascading two hashes is supposed to add their strength. If h(x) =
     f(x) || g(x), a collision in h is supposed to cost 2^((b1+b2)/2) = 2^24
     for 16 + 32 bits. Find a pair of messages that collide under both, and
     count what it actually cost.

What is printed, in this order:
  1. the hash, one block at a time, so you can see it is a real function,
  2. the wrong move: hunt one fixed target (a preimage at 16 bits) and watch
     the calls pile up,
  3. part 1 -- the 16 colliding pairs, then all 2^16 messages re-hashed one
     by one, then the same seed built and hashed a second time,
  4. part 2 -- the 48-bit cascade, with the compression calls it took.
"""

import hashlib
import math
import sys

from Crypto.Cipher import AES

BLOCK = 16

OK = 0
BAD = 0


def check(label, cond):
    """One printed line that is also a check. The count at the bottom is this."""
    global OK, BAD
    if cond:
        OK += 1
    else:
        BAD += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {label}: {cond}")
    return cond


def say(line):
    print(f"  {line}")


# ---------------------------------------------------------------- the hash

def state_key(h, width_bytes):
    """The state, padded into an AES key. Deliberately stupid padding.

    H is the key on the way in, so a 16-bit state is a 16-bit key: two bytes
    repeated eight times. A real hash would never do this. That is the brief
    -- the challenge says make the hash bad on purpose.
    """
    return h.to_bytes(width_bytes, "big") * (BLOCK // width_bytes)


class MDHash:
    """C(h, m) = AES(key=pad(h), block=m), cut down to `width` bytes.

    Merkle-Damgard: the state walks the blocks and each block's ciphertext
    becomes the next key. `calls` counts compression-function evaluations,
    which is the currency this challenge asks you to measure in.
    """

    def __init__(self, width_bits):
        self.width = width_bits // 8
        self.bits = width_bits
        self.calls = 0

    def compress(self, h, block):
        self.calls += 1
        out = AES.new(state_key(h, self.width), AES.MODE_ECB).encrypt(block)
        return int.from_bytes(out[: self.width], "big")

    def __call__(self, msg, h=0):
        for i in range(0, len(msg) - len(msg) % BLOCK, BLOCK):
            h = self.compress(h, msg[i:i + BLOCK])
        return h


def md_pad(msg):
    """0x80, then zeros to the block edge, then the bit length in 8 bytes.

    Every message in this file has the same length, so this tail is byte for
    byte the same for all of them and cannot be what makes them collide.
    """
    tail = b"\x80" + b"\x00" * ((BLOCK - (len(msg) + 9) % BLOCK) % BLOCK)
    return msg + tail + (len(msg) * 8).to_bytes(8, "big")


def h(msg, width_bits=16, h0=0):
    return MDHash(width_bits)(md_pad(msg), h0)


def blocks_from(seed):
    """A deterministic block stream: sha256(seed || counter), first 16 bytes.

    Not the random module. Two machines and two Python versions must produce
    the same 2^16 messages, or "the second run is identical" means nothing.
    """
    i = 0
    while True:
        yield hashlib.sha256(seed + i.to_bytes(8, "big")).digest()[:BLOCK]
        i += 1


# --------------------------------------------------------------- part 1

def colliding_pairs(hashfn, n, seed):
    """n states, and at each one two blocks that land on the same next state.

    Feed a state random blocks until two of them produce the same output.
    That is a birthday search on a 16-bit space: about 2^8 blocks per pair.
    The pair is what gets kept; the work is thrown away.
    """
    stream = blocks_from(seed)
    pairs, state = [], 0
    for _ in range(n):
        seen = {}
        while True:
            m = next(stream)
            nxt = hashfn.compress(state, m)
            if nxt in seen and seen[nxt] != m:
                pairs.append((seen[nxt], m))
                state = nxt
                break
            seen[nxt] = m
    return pairs, state


def messages_from(pairs):
    """2^n messages: at slot i take either block of pair i. Doubles per slot."""
    out = [b""]
    for a, b in pairs:
        out = [m + blk for m in out for blk in (a, b)]
    return out


# --------------------------------------------------------------- part 2

def cascade_pair(f, g, pairs, max_leaves):
    """Two of the f-colliding messages that collide under f AND g.

    Walks the same choice tree as messages_from(), carrying both states down
    each branch, and stops at the first g-state it has seen before. The walk
    shares prefixes, so a leaf costs one compression per level, not two full
    hashes.
    """
    seen = {}
    state = {"leaves": 0, "exhausted": False}
    slots = len(pairs)

    def walk(i, path, sf, sg):
        if i == slots:
            idx = state["leaves"]
            state["leaves"] += 1
            if sg in seen:
                j, other = seen[sg]
                return j, other, idx, path
            seen[sg] = (idx, path)
            if state["leaves"] >= max_leaves:
                state["exhausted"] = True
                return None
            return None
        for k in (0, 1):
            blk = pairs[i][k]
            nf = f.compress(sf, blk)
            ng = g.compress(sg, blk)
            hit = walk(i + 1, path + (blk,), nf, ng)
            if hit or state["exhausted"]:
                return hit
        return None

    return walk(0, (), 0, 0)


# --------------------------------------------------------------- the steps
#
# Each step is a function and a command of its own:
#
#     python3 solvers/s7c52.py 3
#
# prints exactly the box that step 3 carries in the case file. With no
# argument the same six steps run in order and the check count prints once,
# because that count is the whole run's, not any single step's.

_PART1 = None


def part1():
    """The 16 pairs, the shared state and the 2^16 messages, built once."""
    global _PART1
    if _PART1 is None:
        f1 = MDHash(16)
        pairs, shared = colliding_pairs(f1, 16, b"s7c52/part1")
        _PART1 = (pairs, shared, messages_from(pairs), f1.calls)
    return _PART1


def step1():
    print("[1] the hash")
    small = MDHash(16)
    one = small.compress(0, bytes(range(16)))
    say("pad rule: 0x80, zeros to the block edge, then the bit length")
    say(f"block 0..15 from state 0x0000 -> 0x{one:04x}")
    check("the same block twice gives the same state",
          small.compress(0, bytes(range(16))) == one)
    a16, b16 = h(b"A" * 32), h(b"A" * 31 + b"B")
    say(f"f('A'*32) = 0x{a16:04x}   f('A'*31 + 'B') = 0x{b16:04x}")
    check("two different messages, two different hashes", a16 != b16)


def step2():
    print("[2] the wrong move: hunt one fixed target instead of a pair")
    target = h(b"pay mallory 1 coin")
    scan = MDHash(16)
    got = None
    for i in range(1 << 18):
        if scan.compress(0, (i.to_bytes(4, "big") * 4)[:16]) == target:
            got = i
            break
    say(f"scanned single blocks for one target: found={got is not None}, "
        f"calls={scan.calls}")
    say("a preimage spends the whole space per hit; a pair spends 2^8 and "
        "the pair can be reused")


def step3():
    print("[3] part 1: 2^16 messages, all on one 16-bit state")
    pairs, shared, msgs, pair_calls = part1()
    say(f"16 colliding pairs in {pair_calls} compression calls "
        f"(2^16 blocks would be 65536)")
    fchk = MDHash(16)
    at = 0
    each = True
    for a, b in pairs:
        ca, cb = fchk.compress(at, a), fchk.compress(at, b)
        each = each and ca == cb
        at = ca
    check("every pair lands on the same state", each)
    check("the chain ends on the shared state above", at == shared)
    say(f"state after 16 slots: 0x{shared:04x}")
    check(f"{len(msgs)} messages, pairwise distinct",
          len(msgs) == 65536 and len(set(msgs)) == len(msgs))


def step4():
    print("[4] the second run, and the value they share")
    pairs, shared, msgs, _ = part1()
    hashed = [h(m) for m in msgs]
    check(f"all {len(msgs)} re-hashed one by one, distinct hashes = 1",
          len(set(hashed)) == 1)
    say(f"the hash they share: 0x{hashed[0]:04x}, each message {len(msgs[0])} "
        f"bytes plus one padding block")
    pairs2, shared2 = colliding_pairs(MDHash(16), 16, b"s7c52/part1")
    msgs2 = messages_from(pairs2)
    hashed2 = [h(m) for m in msgs2]
    check("second run from the same seed: same pairs, same messages, "
          "same hashes",
          pairs2 == pairs and msgs2 == msgs and hashed2 == hashed
          and shared2 == shared)


def step5():
    global BAD
    print("[5] part 2: cascade f (16 bits) with g (32 bits), billed at 2^24")
    _, _, msgs, pair_calls = part1()
    f2, g = MDHash(16), MDHash(32)
    pairs3, _ = colliding_pairs(f2, 17, b"s7c52/part2")
    f_search = f2.calls
    # 17 slots, so the pool is 2^17 = 2^(32/2): a g-collision is expected
    # about once over. At 16 slots it is a coin flip, and a coin flip is not
    # a demonstration.
    pool = [tuple(p) for p in pairs3]
    n = 1 << len(pool)  # distinct routes in the pool
    expected = n * (n - 1) / 2 / (1 << 32)
    say(f"pool of 2^{len(pool)} routes: expected g-collisions "
        f"C(n,2)/2^32 = {expected:.2f}")
    # the count and the chance are two sentences: 2.00 collisions expected is
    # not "two collisions found", and the Poisson tail says how often a seed
    # with that pool comes back empty.
    say(f"chance of at least one, Poisson estimate: "
        f"{1 - math.exp(-expected):.2f}")
    hit = cascade_pair(f2, g, pool, max_leaves=1 << 19)
    say(f"{len(pool)} f-collisions: {f_search} compression calls")
    if hit is None:
        say(f"no g-collision in the pool after {g.calls} g calls")
        BAD += 1
        return
    i, mi, j, mj = hit
    mi, mj = b"".join(mi), b"".join(mj)
    fmi, fmj = h(mi, 16), h(mj, 16)
    gmi, gmj = h(mi, 32), h(mj, 32)
    say(f"g-collision after {g.calls} g compression calls, between "
        f"messages {i} and {j}")
    slots = len(pool)
    differ = sum(1 for k in range(slots) if mi[k * BLOCK:(k + 1) * BLOCK]
                 != mj[k * BLOCK:(k + 1) * BLOCK])
    check(f"they are different messages (differ in {differ} of {slots} slots)",
          differ > 0)
    say(f"f(mi) = 0x{fmi:04x}  f(mj) = 0x{fmj:04x}")
    say(f"g(mi) = 0x{gmi:08x}  g(mj) = 0x{gmj:08x}")
    check("they collide under both f and g", fmi == fmj and gmi == gmj)
    pool0 = b"".join(p[0] for p in pool)
    check("both really come from the 2^17 pool (its first member has that f)",
          h(pool0, 16) == fmi)
    attack = pair_calls + f2.calls + g.calls
    verify = (len(msgs) + len(msgs)) * (len(msgs[0]) // BLOCK + 1)
    say(f"compression calls: attack {attack}, re-hashing for verification {verify}")
    say(f"attack is 2^{attack.bit_length() - 1}, against 2^24 hashes x 17 "
        f"blocks = {16777216 * 17} for a plain 48-bit birthday search")


def step6():
    print("[6] the floor")
    say("A plain 48-bit birthday search asks 16 million messages to pair off.")
    say("2^17 messages already pair off under the cheap hash, so the second")
    say("hash only has to be checked against a pool that is already the size")
    say("of a 32-bit birthday search. Joining two hashes does not add their")
    say("strength; it gives the attacker the cheaper hash's discount on both.")


STEPS = {1: step1, 2: step2, 3: step3, 4: step4, 5: step5, 6: step6}


def main():
    if len(sys.argv) > 1:
        want = sys.argv[1:]
        if not all(w.isdigit() and int(w) in STEPS for w in want):
            print("usage: python3 solvers/s7c52.py [1 2 3 4 5 6]")
            return 2
        for w in want:
            STEPS[int(w)]()
        return 0 if BAD == 0 else 1
    for n in range(1, 7):
        STEPS[n]()
    print(f"{OK} passed, {BAD} failed")
    return 0 if BAD == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
