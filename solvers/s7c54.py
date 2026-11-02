#!/usr/bin/env python3
"""Cryptopals Set 7 / Challenge 54 -- Nostradamus.

    pip install pycryptodome
    python3 solvers/s7c54.py

The bet this file settles:

  Can I publish a hash TODAY and then, some time later, hand you a message
  I had not written yet whose hash is the one I published?

Nothing in the message is knowable in advance -- not the words, not the
length -- only the hash is fixed. If that works, the published hash is not
a summary of a message, it is a claim about a message that does not exist.

What is printed, in this order:
  1. the hash on a known input, so you can see it is the same 16-bit AES
     hash the two previous case files use,
  2. the wrong move: freeze the hash first and scan for any message that
     lands on it. Watch the count. That is a preimage, and it is the whole
     difficulty of the problem,
  3. the diamond. Build it once, get one hash out of it, then steer TWO
     different messages onto that same hash, neither of them known when
     the diamond was built,
  4. the same build again from the same seed, byte for byte,
  5. what it costs at widths where you could not run the wrong move at all.
"""

import hashlib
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
# Same construction as S7C52 and S7C53: the state becomes the AES key, the
# message block is the plaintext, and the first `width` bytes of the
# ciphertext are the next state. `calls` counts compressions, which is the
# currency every measurement in this file is quoted in.

def state_key(h, width_bytes):
    return h.to_bytes(width_bytes, "big") * (BLOCK // width_bytes)


class MDHash:
    def __init__(self, width_bits):
        self.width = width_bits // 8
        self.bits = width_bits
        self.calls = 0

    def compress(self, h, block):
        self.calls += 1
        out = AES.new(state_key(h, self.width), AES.MODE_ECB).encrypt(block)
        return int.from_bytes(out[: self.width], "big")

    def __call__(self, blocks, h=0):
        for b in blocks:
            h = self.compress(h, b)
        return h


def blocks_from(seed):
    """A deterministic block stream: sha256(seed || counter), first 16 bytes.

    Not the random module. Two machines and two Python versions have to build
    the same diamond, or "the second run is identical" means nothing.
    """
    i = 0
    while True:
        yield hashlib.sha256(seed + i.to_bytes(8, "big")).digest()[:BLOCK]
        i += 1


# ------------------------------------------------------------ the diamond
# K levels. The bottom is 2^K distinct states. Two states are merged by
# finding one block out of each that lands on the SAME next state -- a
# birthday search, so about 2^(b/2) guesses per merge. Repeat upward until
# one state is left. That state is the hash I publish.
#
# What makes it usable later: every merge kept its two blocks, so from any
# leaf I hold the exact block list that climbs to the top. Whoever gets a
# message tomorrow only has to land on ANY leaf.

def _collide(hashfn, a, b, stream):
    """Two blocks, one next state.

    Grow both sides and take the first output they share. Kept in two dicts
    on purpose: one dict lets a state collide with ITSELF, which returns two
    blocks from the same side and silently breaks every route built on it.
    That bug cost me one debugging pass and the check below caught it.

    Birthday search: ~2^(b/2) compressions expected, not 2^b.
    """
    seen_a, seen_b = {}, {}
    while True:
        m = next(stream)
        out = hashfn.compress(a, m)
        if out in seen_b:
            return m, seen_b[out]
        seen_a[out] = m
        m = next(stream)
        out = hashfn.compress(b, m)
        if out in seen_a:
            return seen_a[out], m
        seen_b[out] = m


def build(hashfn, k, seed):
    """The diamond, with every level's links kept.

    up[level][state] = the block that carries that state to its parent.
    Levels are kept apart on purpose: a parent can happen to equal a state
    from an earlier level, and one flat dict would then hand back the wrong
    block for it.
    """
    n = 1 << k
    stream = blocks_from(seed + b"|leaves")
    leaves, seen = [], set()
    while len(leaves) < n:
        s = int.from_bytes(next(stream)[: hashfn.width], "big")
        if s not in seen:
            seen.add(s)
            leaves.append(s)

    up, parent = [], []
    cur = leaves
    for level in range(k):
        stream = blocks_from(seed + b"|merge" + bytes([level]))
        ups, parents, nxt, seen_p = {}, {}, [], set()
        for i in range(0, len(cur), 2):
            a, b = cur[i], cur[i + 1]
            # a level may not hold the same state twice: the route lookup
            # would then hand the same block to two different merges.
            while True:
                ma, mb = _collide(hashfn, a, b, stream)
                p = hashfn.compress(a, ma)
                if p not in seen_p:
                    break
            seen_p.add(p)
            ups[a], ups[b] = ma, mb
            parents[a] = parents[b] = p
            nxt.append(p)
        up.append(ups)
        parent.append(parents)
        cur = nxt
    root = cur[0]

    routes = {}
    for leaf in leaves:
        s, blocks = leaf, []
        for level in range(k):
            blocks.append(up[level][s])
            s = parent[level][s]
        routes[leaf] = blocks
    return root, set(leaves), routes


# ------------------------------------------------------------- the wrong move

def preimage_scan(hashfn, target, seed, cap=1 << 22):
    """Freeze the hash first, then hunt any message tail that lands on it.

    This is the thing the challenge is FORBIDDING you to do: at 16 bits it is
    affordable, at any real width it is not. Run it here and keep the count.
    """
    stream = blocks_from(seed + b"|preimage")
    h = 0x5a5a
    for i in range(cap):
        if hashfn.compress(h, next(stream)) == target:
            return i + 1
    return None


# ------------------------------------------------------------------- driver

def steer(hashfn, suffix, leaves, routes, k, seed):
    """Land a message that was NOT known when the diamond was built.

    Hash the suffix from the standard starting state, then try bridge blocks
    until one of them walks into any leaf. 2^k leaves means ~2^(b-k) tries,
    and k is the knob.
    """
    s = hashfn(suffix)
    stream = blocks_from(seed + b"|bridge" + b"".join(suffix)[:8])
    for i in range(1 << 20):
        m = next(stream)
        if hashfn.compress(s, m) in leaves:
            leaf = hashfn.compress(s, m)
            return suffix + [m] + routes[leaf], i + 1
    return None, None


def main():
    width = 16
    hashfn = MDHash(width)
    print(f"  hash: {width}-bit Merkle-Damgard over AES (same as S7C52/S7C53)")

    # 1. sanity: the hash is a real function
    known = [b"\x00" * 16] * 3
    v1, v2 = MDHash(width)(known), MDHash(width)(known)
    say(f"three zero blocks hash to {v1}, twice in a row: {v1 == v2}")
    check("a different input gives a different value",
          MDHash(width)([b"\x01" * 16] * 3) != v1)

    # 2. the wrong move, measured. Three different targets, because one
    # lucky hit under the expected 2^16 says nothing about the cost.
    scans = []
    for i in range(8):
        n = preimage_scan(MDHash(width), 0x1000 + i, b"wrong" + bytes([i]))
        scans.append(n)
    scans.sort()
    failed = [n for n in scans if n is None]
    done = [n for n in scans if n is not None]
    say(f"wrong move: 8 preimage scans, {len(done)} hits, "
        f"median {done[len(done) // 2]}, min {done[0]}, max {done[-1]}")
    say("wrong move: the spread is the point. A preimage hunt is a geometric")
    say("wrong move: coin, so a single run can land anywhere from 1 to 10x 2^16.")
    check("every preimage scan found its target", not failed)

    # 3. the diamond
    k = 8
    hashfn.calls = 0
    root, leaves, routes = build(hashfn, k, b"diamond-16")
    diamond_cost = hashfn.calls
    say(f"diamond cost: {diamond_cost} compressions for {k} levels")
    say(f"diamond: {k} levels, {len(leaves)} leaves, {len(routes)} routes kept")
    check("every leaf has a route of exactly k blocks",
          all(len(r) == k for r in routes.values()))
    check("every route really lands on the published hash",
          all(hashfn(r, h=leaf) == root for leaf, r in routes.items()))
    say(f"published hash: {root}")

    for name, suffix in (
        ("message A", [b"the rain never came"[:16],
                       b"not once, not at five"[:16]]),
        ("message B", [b"it rained so hard the"[:16],
                       b"street forgot its name"[:16]]),
    ):
        msg, tries = steer(hashfn, suffix, leaves, routes, k, b"diamond-16")
        got = hashfn(msg)
        say(f"{name}: {len(msg)} blocks, {tries} bridge compressions, hash {got}")
        check(f"{name} hashes to the published value", hashfn(msg) == root)

    # 4. two identical runs
    root2, leaves2, routes2 = build(MDHash(width), k, b"diamond-16")
    same = (root2 == root and routes2 == routes)
    check("second build from the same seed: same hash, same routes", same)

    # 5. scaling, with the 16-bit numbers measured above
    say("cost per run, where the wrong move is the column that ends the game:")
    say("  width  diamond (measured law)   preimage (measured law)")
    say(f"  {width:>5}  {diamond_cost:>22,}  {done[len(done) // 2]:>22,}   (both measured)")
    for b in (24, 32, 48, 64):
        say(f"  {b:>5}  {(b // 2) * 2 ** (b // 2):>22,}  {2 ** b:>22,}")
    say(f"  at 16 bits the diamond LOSES: {diamond_cost:,} against a median")
    say(f"  preimage of {done[len(done) // 2]:,}. That is the point of the table --")
    say("  herding is a down payment that only pays off above the crossing.")
    say("  the 16-bit row is measured; the rows above it are the same law")
    say("  scaled up, and are labelled as arithmetic, not as runs.")

    print()
    print(f"{OK} passed, {BAD} failed")
    return 1 if BAD else 0


if __name__ == "__main__":
    sys.exit(main())
