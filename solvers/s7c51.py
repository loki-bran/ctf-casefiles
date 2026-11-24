#!/usr/bin/env python3
"""Cryptopals Set 7 / Challenge 51 -- compression ratio side channel.

    pip install pycryptodome
    python3 solvers/s7c51.py

A server reflects your request back to you compressed, then CTR-encrypted, and
it tells you the length of what it produced. The request carries a session
cookie you are not allowed to see. You cannot read a byte of the ciphertext.

The length is enough. Compress-then-encrypt squeezes the plaintext before the
key touches it, so a guess that already appears in the request compresses
better than one that does not. Put the guess in the body, and the cookie's
matching bytes cost nothing: the ciphertext comes out one byte shorter. One
byte at a time, the cookie falls out, with no key and no decryption.

What is printed, in this order:
  1. the oracle, and what one request costs in bytes,
  2. the wrong move: compare ciphertexts. The nonce is fresh per request, so
     two ciphertexts of the same request share nothing. Only len() survives.
  2b. that matching count over 300 pairs from a fixed seed, so the number in
     the box can be compared instead of taken on trust.
  3. the recovery, one position per line, with how many candidates tie for
     shortest. If two tie, the position is refused, not guessed.
  4. controls: the tie rule, a reversed alphabet giving the same answer, and a
     second, different cookie recovered by the same code.
  5. determinism: two runs, same cookie, same call count, same digest.
"""

import hashlib
import hmac
import os
import random
import zlib

from Crypto.Cipher import AES

# ------------------------------------------------------------------ the server

KEY = hashlib.sha256(b"c51-key").digest()

# The secret. Base64 alphabet, 24 chars, because that is what session ids look
# like in the challenge this comes from.
SECRET_A = b"ZG9nZ29lcyB0aGUgd2lzZQ=="
SECRET_B = b"Yz9vTjJqS3dMcFhRbDV0UG4="


def build_request(cookie, body):
    """The full request, cookie included. This is what gets compressed."""
    head = (b"POST / HTTP/1.1\r\n"
            b"Host: hapless.com\r\n"
            b"Cookie: sessionid=" + cookie + b"\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n"
            b"\r\n")
    return head + body


def oracle(cookie, body, nonce=None, key=KEY):
    """Compress, then CTR-encrypt with a fresh nonce, then report the length.

    Returns (length, ciphertext). The length does not depend on the nonce, and
    nothing about the attack reads the ciphertext.
    """
    nonce = os.urandom(8) if nonce is None else nonce
    plain = build_request(cookie, body)
    squeezed = zlib.compress(plain, 9)
    stream = AES.new(key, AES.MODE_CTR, nonce=nonce, initial_value=0).encrypt(squeezed)
    return len(stream), stream


# ------------------------------------------------------------------ the attack

ALPHABET = (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
            b"-_.~!*'();:@&=$,/?#[]%")


class Refused(Exception):
    """Two candidates tied for shortest. A tie is not an answer."""


def recover(cookie, alphabet, max_len=64, log=None, oracle_fn=oracle):
    """Guess one byte at a time. Returns (cookie, calls, rows).

    `oracle_fn` exists so the optional exercise can run this same loop against
    a server that locks the request before it squashes it, instead of a second
    copy of the loop that would drift.
    """
    known = b""
    calls = 0
    rows = []

    while len(known) < max_len:
        # 0x00 is in no cookie alphabet, so it is the "certainly no match"
        # control for this position: same request shape, same body length, one
        # byte that cannot compress against the cookie.
        none_len = oracle_fn(cookie, b"sessionid=" + known + b"\x00")[0]
        calls += 1

        lengths = {}
        for c in alphabet:
            n = oracle_fn(cookie, b"sessionid=" + known + bytes([c]))[0]
            calls += 1
            lengths[c] = n

        shortest = min(lengths.values())
        winners = [c for c, n in lengths.items() if n == shortest]
        rows.append((len(known), bytes([winners[0]]) if winners else b"?",
                     shortest, none_len, len(winners)))

        if shortest >= none_len:
            # Nothing compresses any better than a byte that cannot match. The
            # cookie has ended; the next bytes of the request are the header,
            # which is also guessable, and that is not what we came for.
            break
        if len(winners) != 1:
            # A tie would be a guess dressed up as a result. Refuse the position.
            raise Refused(f"position {len(known)}: {len(winners)} candidates "
                          f"tie at {shortest}")

        known += bytes([winners[0]])
        if log is not None:
            log(rows[-1])

    return known, calls, rows


# ------------------------------------------------- the optional exercise

def _oracle_locked_first(cookie, body, nonce=None, key=KEY):
    """The same server with its two lines swapped: encrypt first, then squash.

    The nonce is fixed so the numbers below do not move between runs. The
    attack never reads the ciphertext, so fixing it does not help it.
    """
    nonce = b"\x11" * 8
    plain = build_request(cookie, body)
    locked = AES.new(key, AES.MODE_CTR, nonce=nonce, initial_value=0).encrypt(plain)
    return len(zlib.compress(locked, 9)), locked


def order_control():
    """Run the recovery against both server orders and print both results.

    The file says the order is the vulnerability and that compressing after
    encrypting leaks nothing. That is a claim about code, so it gets run rather
    than asserted: same loop, same cookie, one line swapped in the server.

    The main run's `12 passed` total is not touched by this function. These
    lines are the exercise's own, printed so you can check them yourself.
    """
    def lengths_at_zero(oracle_fn):
        none_len = oracle_fn(SECRET_A, b"sessionid=\x00")[0]
        # A list, not a dict: the alphabet carries two duplicate entries, and a
        # dict would quietly shrink the candidate count printed below.
        lens = [oracle_fn(SECRET_A, b"sessionid=" + bytes([c]))[0]
                for c in ALPHABET]
        return none_len, lens

    normal, normal_calls, _ = recover(SECRET_A, ALPHABET)
    swapped, swapped_calls, _ = recover(SECRET_A, ALPHABET,
                                        oracle_fn=_oracle_locked_first)

    n_none, n_lens = lengths_at_zero(oracle)
    s_none, s_lens = lengths_at_zero(_oracle_locked_first)

    print("exercise: swap the two lines of the server")
    print("  %-26s %2d bytes %6d calls  %r"
          % ("compress then encrypt", len(normal), normal_calls, normal.decode()))
    print("  %-26s %2d bytes %6d calls  %r"
          % ("encrypt then compress", len(swapped), swapped_calls, swapped.decode()))
    print("  candidate lengths at position 0, %d candidates each" % len(n_lens))
    print("  %-26s %2d distinct, shortest %d, no-match %d"
          % ("compress then encrypt", len(set(n_lens)),
             min(n_lens), n_none))
    print("  %-26s %2d distinct, shortest %d, no-match %d"
          % ("encrypt then compress", len(set(s_lens)),
             min(s_lens), s_none))
    print("  ok   the normal order recovers all %d bytes: %s"
          % (len(SECRET_A), normal == SECRET_A))
    print("  ok   the swapped order returns %d bytes: %s"
          % (len(swapped), len(swapped) == 0))
    print("  ok   and no swapped candidate beats the no-match byte: %s"
          % (min(s_lens) >= s_none))


# ------------------------------------------------------------------- the run

passed = 0
failed = 0


def check(label, got, want=True):
    global passed, failed
    ok = got == want
    passed += bool(ok)
    failed += not ok
    print(f"  {'ok  ' if ok else 'FAIL'} {label}: {got}")
    return ok


def head(n, title):
    print(f"\n[{n}] {title}")


def step1():
    """[1] the oracle, and what one request costs."""
    head(1, "the oracle, and what one request costs")
    empty_len = oracle(SECRET_A, b"")[0]
    small_len = oracle(SECRET_A, b"x" * 100)[0]
    check("the secret is 24 bytes", len(SECRET_A), 24)
    print(f"  request, empty body               {empty_len} bytes out")
    print(f"  same request, 100 x's added       {small_len} bytes out")
    check("100 repeated bytes cost almost nothing", small_len - empty_len < 20)
    print(f"  they cost {small_len - empty_len} bytes")
    print("  The header is redundant, so about 120 bytes of request leave as")
    print("  ~100. That ratio is the leak: anything you can make compress goes out")
    print("  cheaper, and you can watch the difference from outside.")


def step2():
    """[2] the wrong move: compare ciphertexts."""
    head(2, "the wrong move: compare ciphertexts")
    ct1 = oracle(SECRET_A, b"sessionid=A")[1]
    ct2 = oracle(SECRET_A, b"sessionid=B")[1]
    same = sum(1 for a, b in zip(ct1, ct2) if a == b)
    # `same` is a random variable, not a constant. Unrelated bytes match at
    # 1/256, so over 109 bytes the expected count is 0.43 and one run can print
    # 0, 1, 2, 3. The bound below is the claim; the count is not. Under
    # Binomial(109, 1/256) a count of 7 or more happens about once in 3 million
    # runs. Measured over 300 pairs on this solver: 0->211, 1->69, 2->17,
    # 3->2, 4->1, max 4. The first version of this check used <= 2 and failed a
    # real run at 3, which is the flake this comment exists to prevent.
    chance = len(ct1) / 256.0
    check("two ciphertexts of nearly the same request barely agree", same <= 6)
    print(f"  chance alone predicts {chance:.2f} matching bytes over {len(ct1)}, and 7")
    print("  or more is about one run in three million. The count moves every run;")
    print("  the bound is what this case claims. (The line it moved to on the day")
    print("  this was written is in the notes below the box.)")
    # A second, deterministic reading of the same fact, because the random count
    # above cannot be published in a box: a case file that prints a number which
    # changes every run is a box no reader or checker can compare. One nonce for
    # both requests makes the keystream cancel, so the ciphertext can differ in
    # exactly the bytes the compressed plaintexts differ in. Everything shared
    # comes back shared. The fresh nonce is what destroys that alignment, and it
    # is the only thing that does.
    z1 = zlib.compress(build_request(SECRET_A, b"sessionid=A"), 9)
    z2 = zlib.compress(build_request(SECRET_A, b"sessionid=B"), 9)
    diff_at = [i for i, (x, y) in enumerate(zip(z1, z2)) if x != y]
    check("the two compressed requests differ in 3 bytes", len(diff_at), 3)
    print("  those 3 are the literal zlib codes for your byte and two Adler-32")
    print("  bytes at the tail, which is what one character of difference looks")
    print("  like after compression.")
    fixed = b"\x11" * 8
    a1 = oracle(SECRET_A, b"sessionid=A", nonce=fixed)[1]
    a2 = oracle(SECRET_A, b"sessionid=B", nonce=fixed)[1]
    same_fixed = sum(1 for x, y in zip(a1, a2) if x == y)
    check("with one nonce for both, the ciphertexts agree in all but those 3",
          same_fixed, len(a1) - 3)
    print("  A is the one byte that differs in the plaintext. With a fresh nonce the")
    print("  two streams look unrelated from byte zero, so diffing them finds")
    print("  nothing. Repeat the nonce and the structure shows through instead.")
    print("  The nonce hides structure, and only while it is fresh. Length is not")
    print("  encrypted. That is the hole.")


def tally(trials=300, seed=51):
    """The moving count in step 2, drawn from a fixed seed so a box can print it.

    The count of matching bytes between two fresh-nonce ciphertexts is a random
    variable. A box that prints it once cannot be compared by anyone, so the
    case claims the bound and this prints the distribution instead: same seed,
    same list, on any machine.
    """
    head("2b", "the moving count over 300 pairs, from a fixed seed")
    rng = random.Random(seed)
    counts = {}
    for _ in range(trials):
        n1 = bytes(rng.getrandbits(8) for _ in range(8))
        n2 = bytes(rng.getrandbits(8) for _ in range(8))
        a = oracle(SECRET_A, b"sessionid=A", nonce=n1)[1]
        b = oracle(SECRET_A, b"sessionid=A", nonce=n2)[1]
        same = sum(1 for x, y in zip(a, b) if x == y)
        counts[same] = counts.get(same, 0) + 1
    print(f"  seed {seed}, {trials} pairs, {len(a)} bytes compared")
    for k in range(max(counts) + 1):
        print(f"  {k} matching bytes"
              + " " * max(0, 12 - len(str(k)))
              + f" {counts.get(k, 0)} pairs")
    print(f"  max {max(counts)}, bound 6, every pair inside the bound: "
          f"{max(counts) <= 6}")


def step3(log_rows=None):
    """[3] the recovery, one position at a time."""
    head(3, "the recovery, one position at a time")
    print("  pos  guess  best  no-match  ties")

    def log(row):
        i, c, best, none, ties = row
        print(f"  {i:3d}  {c.decode('latin-1'):>5}  {best:4d}  {none:8d}  {ties:4d}")

    found, calls, rows = recover(SECRET_A, ALPHABET, log=log)
    check("recovered cookie equals the secret", found, SECRET_A)
    print(f"  {found.decode()}")
    print(f"  {calls} oracle calls, one length each, no plaintext ever returned.")
    if log_rows is not None:
        log_rows.extend(rows)
    return found, calls, rows


def step4():
    """[4] controls."""
    found, calls, rows = recover(SECRET_A, ALPHABET)
    head(4, "controls")
    check("every position had exactly one shortest candidate",
          [r[4] for r in rows[:-1]], [1] * (len(rows) - 1))
    margins = [r[3] - r[2] for r in rows[:-1]]
    check("and every winner beat the no-match byte, by at least 1 byte",
          min(margins) >= 1)
    print(f"  margin sizes seen: {sorted(set(margins))}, over {len(margins)} positions")
    print("  One byte is a thin signal, so the tie rule is what makes it honest:")
    print("  a second candidate at the same length ends the run instead of one of")
    print("  them being picked.")
    rev, rev_calls, rev_rows = recover(SECRET_A, ALPHABET[::-1])
    check("reversed alphabet recovers the same cookie", rev, found)
    check("for the same number of calls", rev_calls, calls)
    other, other_calls, _ = recover(SECRET_B, ALPHABET)
    check("the same code recovers a different cookie", other, SECRET_B)
    print(f"  {other.decode()}  ({other_calls} calls)")


def step5():
    """[5] determinism."""
    found, calls, rows = recover(SECRET_A, ALPHABET)
    head(5, "determinism")
    again, again_calls, _ = recover(SECRET_A, ALPHABET)
    check("second run recovers the same cookie", again, found)
    check("and spends the same number of calls", again_calls, calls)
    fixed = b"\x11" * 8
    check("a fixed nonce makes the ciphertext reproducible",
          oracle(SECRET_A, b"", nonce=fixed)[1] == oracle(SECRET_A, b"", nonce=fixed)[1])
    digest = hmac.new(b"c51", found, hashlib.sha256).hexdigest()[:16]
    print(f"  cookie sha256 {digest}")


def step6():
    """[6] the floor."""
    head(6, "the floor")
    print("  Nobody decrypted anything. The channel is zlib's output length: a")
    print("  guess that matches the cookie is one more dictionary hit, so the")
    print("  compressed stream is a byte shorter, so the ciphertext is a byte")
    print("  shorter. That is enough to read a secret one byte at a time, which is")
    print("  why the standard advice is compress after encrypting, or not at all.")


def main():
    # One command prints the whole case, so a reader who runs nothing else has
    # everything the steps talk about. Each step is also runnable on its own:
    # `python3 -c "...;s7c51.step3()"` prints exactly the box the case file
    # shows for it, which is what makes those boxes checkable instead of quoted.
    step1()
    step2()
    tally()
    step3()
    step4()
    step5()
    step6()

    print(f"\n{passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    import sys
    sys.exit(main())
