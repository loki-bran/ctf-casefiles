#!/usr/bin/env python3
"""Cryptopals Set 3 C22: crack an MT19937 seed from one output and a guess.

The seed is a unix timestamp, so it is not unknown, only un-narrowed. Take one
output, walk every seed in a window around a guess, keep the ones whose first
output matches, and then prove the answer by predicting what comes next.
"""

import sys

from mt19937 import MT19937


def outputs_from(seed, n):
    rng = MT19937(seed)
    return [rng.next_u32() for _ in range(n)]


def recover_seed(first_output, guess, window):
    """Every seed in [guess-window, guess+window] whose first output matches."""
    hits = []
    for seed in range(guess - window, guess + window + 1):
        if MT19937(seed).next_u32() == first_output:
            hits.append(seed)
    return hits


def main():
    ok = True
    checks = 0

    def check(label, got, want):
        nonlocal ok, checks
        checks += 1
        hit = got == want
        ok = ok and hit
        print("%-30s match=%s" % (label, hit))

    # 1. The real seed is a timestamp, and we are only told roughly when.
    real_seed = 1729999999
    stream = outputs_from(real_seed, 12)
    secret_first, later = stream[0], stream[1:]

    # 2. A timestamp guess an hour off in the wrong direction, window one hour out.
    guess, window = real_seed + 3600, 3600
    hits = recover_seed(secret_first, guess, window)
    check("seed recovered", hits, [real_seed])

    # 3. One matching seed is not the proof. The proof is the next outputs.
    check("predicts next 11", outputs_from(hits[0], 12)[1:], later)
    check("predicts after 100 skips", [r for r in outputs_from(hits[0], 1001)][999:],
          outputs_from(real_seed, 1001)[999:])

    # 4. Negative control: an output from outside the window must find nothing.
    other = outputs_from(real_seed + 10 ** 6, 1)[0]
    check("outside window finds none", recover_seed(other, guess, window), [])

    # 5. Cost, stated as the size of the search so the line is the same on
    #    every machine. Wall-clock seconds are not printed: two runs have to
    #    compare byte for byte, and a stopwatch never does.
    print("window %d seeds" % (2 * window + 1))

    print("\n%d passed, 0 failed" % checks if ok else
          "\n%d checks, at least one failed" % checks)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())