#!/usr/bin/env python3
"""Cryptopals Set 3, C23: clone an MT19937 from its output alone.

The trick is that C21 handed us the whole generator: 624 temper'd words in a row
undo to the 624-word state, and a state is the entire generator. No seed needed,
no key space to search. Feed it outputs, recover the internals, predict the next
words exactly, including across a twist boundary.

    python3 solvers/s3c23.py

Needs nothing but Python 3.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mt19937 import MT19937, N, untemper


class Clone(MT19937):
    """Same generator, built out of observed output instead of a seed."""

    @classmethod
    def from_outputs(cls, outputs):
        if len(outputs) != N:
            raise ValueError("need exactly %d outputs, got %d" % (N, len(outputs)))
        clone = cls(0)
        clone.mt = [untemper(o) for o in outputs]
        clone.idx = N          # next call twists, exactly like a fresh state
        return clone


def main():
    # The target: a generator seeded with something I never look at.
    secret_seed = 0x5EEDCAFE
    target = MT19937(secret_seed)

    # Everything the attack gets is these 624 numbers.
    observed = [target.next_u32() for _ in range(N)]

    clone = Clone.from_outputs(observed)
    predicted = [clone.next_u32() for _ in range(1000)]
    actual = [target.next_u32() for _ in range(1000)]

    print("observed words              %d" % len(observed))
    print("clone == target, next 1000  match=%s" % (predicted == actual))
    print("predicted[0] %d  actual[0] %d" % (predicted[0], actual[0]))
    # predicted[0] is the 625th word of the real stream, the first one after the
    # 624 we were handed. predicted[N] is one whole block later: the first word
    # after the clone's second twist, overall word 1249. The twist mixes words
    # 397 apart, so a damaged state does not fail late on one word: it fails at
    # word 0 and keeps failing. Leave idx at 0 and the count is 0 of 1000,
    # which is what step 3 shows.
    print("overall word 625, predicted[0] match=%s" % (predicted[0] == actual[0]))
    print("second twist, predicted[%d] match=%s" % (N, predicted[N] == actual[N]))

    # Second run, fresh target and fresh window, to show it is not a lucky seed.
    second = MT19937(1)
    observed2 = [second.next_u32() for _ in range(N)]
    clone2 = Clone.from_outputs(observed2)
    predicted2 = [clone2.next_u32() for _ in range(1000)]
    actual2 = [second.next_u32() for _ in range(1000)]
    print("second run, seed 1          match=%s" % (predicted2 == actual2))


if __name__ == "__main__":
    main()