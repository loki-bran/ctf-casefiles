#!/usr/bin/env python3
"""Cryptopals Set 7 / Challenge 55 -- MD4 collisions.

    pip install pycryptodome
    python3 solvers/s7c55.py            # check the committed pair (fast)
    python3 solvers/s7c55.py --search   # rebuild the search and find it again

The bet this file settles:

  Can two different 64-byte blocks hash to the same MD4 digest?

MD4 is the hash Rivest shipped in 1990, before MD5. The design promise was
that changing any bit of the input changes the digest unpredictably. A
collision is the direct contradiction of that promise, and MD4 died of it.

What is printed, in this order:
  1. the pair, and where the two blocks differ (one byte, in word 12),
  2. the digest under pycryptodome's MD4, which is not my code,
  3. the digest under my own RFC 1320 implementation, so the two agree,
  4. the count of compressions the search spent finding it,
  5. with --search: the search recompiled and run twice from the same seed,
     and the output compared byte for byte.

Why --search is separate: the search needs a C compiler and about 20 seconds.
The committed pair needs neither, so this file stays runnable on a machine
where gcc is absent. If you want to see the collision produced rather than
checked, run --search.
"""

import os
import struct
import subprocess
import sys
import tempfile

from Crypto.Hash import MD4

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import md4_lib  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAIR = os.path.join(ROOT, "data", "s7c55_pair.txt")
SRC = os.path.join(ROOT, "solvers", "s7c55_search.c")

OK = 0
BAD = 0


def check(label, cond):
    global OK, BAD
    if cond:
        OK += 1
        print(f"  ok   {label}: True")
    else:
        BAD += 1
        print(f"  FAIL {label}: False")
    return cond


def words_to_block(h):
    """The search prints word values; MD4 wants them little-endian in the block."""
    assert len(h) == 128, len(h)
    return b"".join(struct.pack("<I", int(h[i:i + 8], 16)) for i in range(0, 128, 8))


def load_pair():
    fields = {}
    with open(PAIR) as fh:
        for line in fh:
            if " " in line:
                k, v = line.split(None, 1)
                fields[k] = v.strip()
    return fields


def digests(m1, m2):
    return (MD4.new(m1).hexdigest(), MD4.new(m2).hexdigest(),
            md4_lib.digest(m1).hex(), md4_lib.digest(m2).hex())


def run_search():
    """Compile the search, run it twice from a fixed seed, compare."""
    out = []
    with tempfile.TemporaryDirectory() as td:
        exe = os.path.join(td, "md4search")
        cc = subprocess.run(["gcc", "-O2", "-o", exe, SRC],
                            capture_output=True, text=True)
        if cc.returncode != 0:
            print("  gcc failed; --search needs a C compiler")
            print(cc.stderr.strip()[:400])
            return None
        for _ in range(2):
            r = subprocess.run([exe], capture_output=True, text=True, timeout=600)
            out.append(r.stdout)
    return out


def main():
    fields = load_pair()
    trials = fields["trials"]
    m1 = words_to_block(fields["m1"])
    m2 = words_to_block(fields["m2"])

    print(f"  block 1: {m1.hex()}")
    print(f"  block 2: {m2.hex()}")
    diff = [i for i in range(len(m1)) if m1[i] != m2[i]]
    print(f"  bytes differing: {len(diff)} (at {diff}), one word-12 increment")
    check("the two blocks are 64 bytes", len(m1) == 64 and len(m2) == 64)
    check("the two blocks differ", m1 != m2)

    d1, d2, e1, e2 = digests(m1, m2)
    print(f"  pycryptodome md4(block 1): {d1}")
    print(f"  pycryptodome md4(block 2): {d2}")
    check("an independent implementation agrees they collide", d1 == d2)

    print(f"  my own md4 (RFC 1320) block 1: {e1}")
    print(f"  my own md4 (RFC 1320) block 2: {e2}")
    check("my implementation agrees with the independent one", e1 == d1 and e2 == d2)

    print(f"  compressions spent finding it: {trials}")

    # a collision on one block is a collision on the padded message too, because
    # both messages are the same length and the padding block is identical
    padded1, padded2 = md4_lib.pad(m1), md4_lib.pad(m2)
    check("padding is identical for both, so the full-message digests collide",
          len(padded1) == len(padded2) == 128 and padded1[64:] == padded2[64:])

    # The wrong move, measured rather than asserted: hash random pairs and count
    # collisions. The count is zero, and the expected count is 1e6/2^128, so the
    # run could not have found one at any speed. That is the scale difference the
    # attack in this file exists to skip.
    import random
    rng = random.Random(55)
    pairs = 1000000
    hits = 0
    for _ in range(pairs):
        x = rng.getrandbits(512).to_bytes(64, "little")
        y = rng.getrandbits(512).to_bytes(64, "little")
        if MD4.new(x).digest() == MD4.new(y).digest():
            hits += 1
    print(f"  wrong move: {pairs} random 64-byte pairs hashed, {hits} collisions; "
          f"expected {pairs / 2**128:.1e}")
    check("random pairs do not collide by chance, at any affordable count", hits == 0)

    if "--search" in sys.argv:
        runs = run_search()
        if runs is not None:
            def parse(txt):
                lines = txt.split()
                return lines[2], lines[3]  # after "trials <n>"

            a1, b1_ = parse(runs[0])
            check("search rerun 1 reproduced the committed pair",
                  words_to_block(a1) == m1 and words_to_block(b1_) == m2)
            check("search rerun 2 is byte-identical to rerun 1", runs[0] == runs[1])

    print(f"{OK} passed, {BAD} failed")
    return 0 if BAD == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
