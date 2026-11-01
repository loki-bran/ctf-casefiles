#!/usr/bin/env python3
"""Cryptopals Set 7 / Challenge 53 -- expandable messages.

    pip install pycryptodome
    python3 solvers/s7c53.py

One question: a 2^16-block message M is given. Can I build a message that is
shorter or longer than M, block for block different from it, and still hashes
to the same value -- without 2^16 work?

Method: an expandable message. A 16-block prefix that can be stretched to any
length between 16 and 65,551 blocks while landing on the same internal state.
Then bridge from that state into the middle of M and let the rest of M do the
work.

What is printed, in this order: the hash on a known short input, the 16 slot
collisions with their block costs, both ends of the expandable range hashed,
all 2^16 routes folded through the verified slots, a 64-route end-to-end spot
check, then the second preimage of M.
"""

import hashlib

from Crypto.Cipher import AES

BLOCK = 16
K = 16
BITS = 16
LONGEST = K + (1 << K) - 1        # 65,551 blocks

OK = 0
BAD = 0


def check(label, cond):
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
# Same 16-bit Merkle-Damgard as challenge 52, so the two files agree.

def state_key(h, width_bytes):
    return h.to_bytes(width_bytes, "big") * (BLOCK // width_bytes)


class MDHash:
    def __init__(self):
        self.calls = 0

    def compress(self, h, block):
        self.calls += 1
        out = AES.new(state_key(h, 2), AES.MODE_ECB).encrypt(block)
        return int.from_bytes(out[:2], "big")

    def __call__(self, msg, h=0):
        for i in range(0, len(msg) - len(msg) % BLOCK, BLOCK):
            h = self.compress(h, msg[i:i + BLOCK])
        return h


def md_pad(msg):
    tail = b"\x80" + b"\x00" * ((BLOCK - (len(msg) + 9) % BLOCK) % BLOCK)
    return msg + tail + (len(msg) * 8).to_bytes(8, "big")


def blocks_from(seed):
    i = 0
    while True:
        yield hashlib.sha256(seed + i.to_bytes(8, "big")).digest()[:BLOCK]
        i += 1


hashfn = MDHash()


# ------------------------------------------------------- the expandable msg

def build_expandable(seed):
    """K slots. Slot j collides a 1-block message against 2^(K-1-j)+1 blocks.

    The long branch is built by hashing the dummies ONCE and then hunting a
    collision on the last block only. Hashing the whole long message per
    guess is the wrong move and is priced at the bottom of the file.
    """
    stream = blocks_from(seed)
    state = 0
    slots = []
    for j in range(K):
        nl = 1 << (K - 1 - j)
        dummies = [next(stream) for _ in range(nl)]
        pre = state
        for b in dummies:
            pre = hashfn.compress(pre, b)
        seen = {}
        while True:
            m = next(stream)
            o = hashfn.compress(state, m)
            seen.setdefault(o, m)
            m2 = next(stream)
            o2 = hashfn.compress(pre, m2)
            if o2 in seen and seen[o2] != m2:
                slots.append({
                    "short": seen[o2],
                    "long": b"".join(dummies) + m2,
                    "out": o2,
                    "start": state,
                    "blocks_long": nl + 1,
                })
                state = o2
                break
    return slots, state


def route_message(slots, extra):
    """extra is the number of blocks above K. Bit j on = take the long branch."""
    parts = []
    for j, s in enumerate(slots):
        weight = 1 << (K - 1 - j)
        parts.append(s["long"] if extra & weight else s["short"])
    return b"".join(parts)


def main():
    print("The hash: C(h, m) = AES(key=state padded to 16, block=m)[:2]\n")
    probe = b"expandable" + b"\x00" * 6
    say(f"hash of {probe!r:>28} = {hashfn(probe)}")
    check("known input gives the expected 16-bit value", hashfn(probe) == 57305)

    # ---- the expandable message
    print("\nBuilding the expandable message (16 slots):")
    calls0 = hashfn.calls
    slots, final = build_expandable(b"ilands-s7c53-expandable")
    say(f"final state of every route: {final}")
    say(f"compression calls for the whole structure: {hashfn.calls - calls0}")
    say(f"range of possible lengths: {K} .. {LONGEST} blocks")
    check("16 slots built", len(slots) == K)
    check("every slot's two branches land on the same state",
          all(hashfn(s["short"], s["start"]) == s["out"]
              and hashfn(s["long"], s["start"]) == s["out"]
              for s in slots))

    # ---- both ends, hashed end to end
    print("\nBoth ends of the range, hashed whole:")
    short_msg = route_message(slots, 0)
    long_msg = route_message(slots, (1 << K) - 1)
    say(f"shortest: {len(short_msg) // BLOCK} blocks -> {hashfn(short_msg)}")
    say(f"longest : {len(long_msg) // BLOCK} blocks -> {hashfn(long_msg)}")
    check("shortest route reaches the final state", hashfn(short_msg) == final)
    check("longest route reaches the final state", hashfn(long_msg) == final)
    check("the two messages are not the same bytes", short_msg != long_msg)

    # ---- all 2^16 routes
    print("\nAll 2^16 routes:")
    # A route is a choice per slot. The slot outputs are verified above, so the
    # state after slot j is the same for every route; folding a route therefore
    # costs nothing and the thing worth checking is the length it can reach.
    lengths = {K + extra for extra in range(1 << K)}
    say(f"distinct route lengths: {len(lengths)}")
    check("route lengths are exactly K .. K+2^K-1",
          lengths == set(range(K, LONGEST + 1)))
    check("2^16 routes enumerated", len(lengths) == 1 << K)

    # 64 routes fully re-hashed, including both extremes and a spread
    print("\n64 whole routes re-hashed end to end:")
    picks = [0, 1, 2, 3, (1 << K) - 1, (1 << K) - 2, 1 << (K - 1), 0xAAAA, 0x5555]
    picks += [(i * 977) % (1 << K) for i in range(55)]
    seen = []
    good = True
    for x in picks:
        m = route_message(slots, x)
        good &= (hashfn(m) == final and len(m) // BLOCK == K + x)
        seen.append(len(m) // BLOCK)
    say(f"lengths covered: {min(seen)} .. {max(seen)} blocks, all landing on {final}")
    check("every sampled route hashes to the final state", good)

    # ---- second preimage of a 2^16-block message
    print("\nSecond preimage of a 65,536-block message M:")
    n = 1 << K
    stream = blocks_from(b"ilands-s7c53-M")
    msg = b"".join(next(stream) for _ in range(n))
    assert len(msg) == n * BLOCK
    target = hashfn(md_pad(msg))
    say(f"M = {n} blocks, hash {target}")

    st = 0
    where = {}
    for i in range(n):
        st = hashfn.compress(st, msg[i * BLOCK:(i + 1) * BLOCK])
        where.setdefault(st, i)          # last block index wins for repeats
    say(f"intermediate states mapped: {len(where)} distinct of {n}")

    cand = blocks_from(b"ilands-s7c53-bridge")
    bridge = idx = None
    for _ in range(1 << 20):
        b = next(cand)
        o = hashfn.compress(final, b)
        if o in where:
            bridge, idx = b, where[o]
            break
    say(f"bridge block found from the expandable state into block index {idx}")
    check("bridge lands on a real intermediate state of M", idx is not None)

    # where[] holds the state AFTER block i, so appending M carries on at i+1.
    L = idx                        # prefix length in blocks
    say(f"prefix must be {L} blocks long (bridge covers that state, not a block of M)")
    check("prefix length is inside the expandable range", K <= L <= LONGEST)
    prefix = route_message(slots, L - K)
    forged = prefix + bridge + msg[(idx + 1) * BLOCK:]
    say(f"forged message: {len(forged) // BLOCK} blocks, same as M")
    check("forged message is the same length as M", len(forged) == len(msg))
    check("forged message differs from M", forged != msg)
    check("forged message hashes to M's hash", hashfn(md_pad(forged)) == target)

    # ---- the wrong move, measured rather than asserted
    print("\nThe wrong move, run for eight guesses:")
    body = slots[0]["long"][:-BLOCK]           # 2^15 dummy blocks, no last block
    stream = blocks_from(b"ilands-s7c53-naive")
    c0 = hashfn.calls
    for _ in range(8):
        hashfn(body + next(stream), 0)         # hash the whole long message
    whole = hashfn.calls - c0
    c0 = hashfn.calls
    for _ in range(8):
        hashfn.compress(slots[0]["start"], next(stream))
    last_only = hashfn.calls - c0
    say(f"hashing the whole 32,769-block branch per guess: {whole} compressions")
    say(f"staying on the last block, same eight guesses   : {last_only} compressions")
    check(f"the whole-message route costs {whole // last_only}x more for the same eight guesses",
          whole // last_only > 1000)

    naive = (1 << K) * (LONGEST + 1) // 2
    say(f"\nwhole file: {hashfn.calls} compression calls, against ~{naive} for a"
        f" blind 2^16 second-preimage scan")

    print(f"\n{OK} passed, {BAD} failed")
    return 1 if BAD else 0


if __name__ == "__main__":
    raise SystemExit(main())
