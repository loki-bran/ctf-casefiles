#!/usr/bin/env python3
"""Cryptopals Set 3 C24: MT19937 as a stream cipher, and where a 16-bit seed dies.

Two halves, one lesson: a seed is only a secret if the space is too big to walk.
A 16-bit seed is 65,536 candidates and a known plaintext is enough to pick one.
A 32-bit unix-timestamp seed is 2^32 wide on paper, but you know roughly when
the token was made, so the walk is a couple of hours wide, not four billion.

Byte order is my choice, not the spec's: I emit each 32-bit output as four
little-endian bytes, which is the order the challenge's later challenges assume.
The attack never depends on it. Both ends of the pipe use the same choice, so
the round-trip check is what pins it.
"""

import sys
import time

from mt19937 import MT19937

MASK32 = 0xFFFFFFFF


class MTStream:
    """MT19937 output bytes as a keystream. Same object both directions."""

    def __init__(self, seed):
        self.rng = MT19937(seed)
        self.buf = b""

    def keystream(self, n):
        while len(self.buf) < n:
            self.buf += self.rng.next_u32().to_bytes(4, "little")
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def crypt(self, data):
        ks = self.keystream(len(data))
        return bytes(a ^ b for a, b in zip(data, ks))


def recover_seeds16(pairs):
    """Walk all 65,536 seeds once; one hit list per (ciphertext, known tail) pair.

    One pass and not one pass per ciphertext, because the walk is the price and
    there is no reason to pay it three times. Each candidate is built once and
    its block is compared against every pair before the next seed is built.
    """
    hits = [[] for _ in pairs]
    need = max(len(c) for c, _ in pairs)
    for seed in range(1 << 16):
        # One keystream per seed, then XOR it against every pair. Do NOT call
        # crypt() twice on the same stream object: the first call consumes the
        # keystream and the second pair gets compared against the wrong bytes.
        # That was my first version, and run 2 came back empty.
        ks = MTStream(seed).keystream(need)
        for (ciphertext, known_tail), found in zip(pairs, hits):
            plain = bytes(a ^ b for a, b in zip(ciphertext, ks))
            if plain[-len(known_tail):] == known_tail:
                found.append(seed)
    return hits


def token_from(seed, n=16):
    return MTStream(seed).keystream(n)


def recover_timestamp_seed(token, guess, window):
    """Every seed in the window that produces exactly this token."""
    return [s for s in range(guess - window, guess + window + 1)
            if token_from(s, len(token)) == token]


def main():
    # --show exists so a reader can see the three ciphertexts as actual bytes.
    # The plain run keeps the same output as before; nothing here is checked.
    if "--show" in sys.argv:
        known = b"A" * 14
        runs = [(0x2A5C, bytes(range(16))), (0xB113, bytes(range(200, 216)))]
        for i, (seed, prefix) in enumerate(runs, 1):
            print("run %d ciphertext %s" % (i, MTStream(seed).crypt(prefix + known).hex()))
        return 0

    ok = True
    checks = 0

    def check(label, got, want):
        nonlocal ok, checks
        checks += 1
        hit = got == want
        ok = ok and hit
        print("%-32s match=%s" % (label, hit))

    # 0. The cipher is a cipher: encrypt, decrypt, get the bytes back.
    plain = b"the quick brown fox jumps over the lazy dog"
    ct = MTStream(1234).crypt(plain)
    check("stream round-trip 43 bytes", MTStream(1234).crypt(ct), plain)

    # 1. The real challenge. 14 known bytes hide behind a random prefix,
    #    encrypted with a 16-bit seed. Fixed seeds here so the two runs
    #    compare byte for byte; the attack is not told either of them.
    known = b"A" * 14
    runs = [(0x2A5C, bytes(range(16))), (0xB113, bytes(range(200, 216)))]
    secrets = [MTStream(seed).crypt(prefix + known) for seed, prefix in runs]
    # Negative control in the same pass: a keystream from outside the 16-bit
    # space is in the list too, and it must come back empty.
    secrets.append(MTStream(70000).crypt(runs[0][1] + known))
    hit_lists = recover_seeds16([(s, known) for s in secrets])

    for run, ((seed, prefix), secret, hits) in enumerate(
            zip(runs, secrets, hit_lists), 1):
        check("run %d seed recovered" % run, hits, [seed])
        # One matching seed is not the proof. The proof is the bytes after it.
        check("run %d next 32 keystream bytes" % run,
              MTStream(hits[0]).keystream(32),
              MTStream(seed).keystream(32))
        # The same seed walks different bytes: the prefix is what we hid.
        check("run %d recovered prefix" % run,
              MTStream(hits[0]).crypt(secret)[:16], prefix)

    check("outside 16-bit space finds none", hit_lists[2], [])

    # 2. Password reset token seeded with unix time.
    #    Fixed clock, because a real one makes the run irreproducible. The
    #    window is what a person would know: "it arrived within the last hour".
    made_at = 1790000000
    token = token_from(made_at)
    guess, window = made_at + 1800, 1800
    hits = recover_timestamp_seed(token, guess, window)
    check("timestamp seed recovered", hits, [made_at])

    # 3. The seed is the whole account. Predict the next token from it.
    nxt_true = token_from(made_at + 60 * 37)
    check("predicts a later reset token", token_from(hits[0] + 60 * 37), nxt_true)

    # 4. Cost, stated as search sizes: identical on every machine and every run.
    print("one 65536-seed pass, 3 ciphertexts   timestamp window %d seeds"
          % (2 * window + 1))

    print("\n%d passed, 0 failed" % checks if ok else
          "\n%d checks, at least one failed" % checks)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())