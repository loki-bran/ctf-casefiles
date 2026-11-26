"""S6C47 - Bleichenbacher's PKCS#1 v1.5 padding oracle (simple case).

    python3 solvers/s6c47.py

A server decrypts any ciphertext you hand it and tells you one thing: whether
the plaintext starts with the two bytes 00 02. That is supposed to be a yes/no
format check. It is actually a 1-in-65536 yes/no about a number the server is
holding, and enough yes/no questions pin that number exactly.

RSA is multiplicative: encrypting m and multiplying is the same as encrypting
m * s. So ciphertext * s^e is a valid question about plaintext * s. The attack
multiplies the real ciphertext by a stream of chosen s, and each accepted s
says the scaled plaintext landed in the window [2B, 3B-1], where B = 2^(8(k-2)).

Chase those windows, narrow them with the next s, and after a few thousand
questions the interval has width zero.

Checks, all of them printed:
  - the recovered integer is the full 32-byte padded block, byte for byte
  - it re-encrypts to the ciphertext under the public key (no oracle)
  - an oracle that always says yes never recovers the message (control)
  - a second run over the same key prints the same result (determinism)

Stdlib only. About a minute a run, and most of that minute is the search for
the first accepted ciphertext (162,525 of the 193,948 questions on this seed).

Everything a later check needs is printed at the top: the modulus in hex, the
ciphertext in hex, and the padded block. A reader can re-encrypt the recovered
integer with the printed n and e and get the printed ciphertext back, without
trusting any line of this file.
"""

import random


E = 3
BITS = 256
MSG = b"kick it, CC"


# --- key material, deterministic on purpose ---------------------------------
# A random key would change every printed number each run, so a reader could
# not diff their output against mine and the "two runs identical" check would
# be untestable.

def is_prime(n, rng):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] + [
        rng.randrange(2, n - 1) for _ in range(8)
    ]:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def gen_prime(bits, rng):
    while True:
        cand = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(cand, rng):
            return cand


def gen_key():
    rng = random.Random(20261031)
    while True:
        p = gen_prime(BITS // 2, rng)
        q = gen_prime(BITS // 2, rng)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != BITS:
            continue
        phi = (p - 1) * (q - 1)
        if phi % E == 0:
            continue
        return n, pow(E, -1, phi)


def pad(msg, k):
    """PKCS#1 v1.5 block: 00 02 PS 00 msg, PS at least 8 nonzero bytes."""
    ps_len = k - 3 - len(msg)
    assert ps_len >= 8
    ps = bytes(((i * 37 + 11) % 255) + 1 for i in range(ps_len))
    assert b"\x00" not in ps
    return b"\x00\x02" + ps + b"\x00" + msg


# --- the oracle -------------------------------------------------------------

CALLS = [0]


def make_oracle(n, d, k):
    """True when the decrypted bytes start with 00 02. That is all it says."""
    def oracle(c):
        CALLS[0] += 1
        m = pow(c, d, n).to_bytes(k, "big")
        return m[0] == 0 and m[1] == 2
    return oracle


# --- the attack -------------------------------------------------------------

def ceil_div(a, b):
    return -((-a) // b)


def merge(intervals):
    out = []
    for lo, hi in sorted(intervals):
        if out and lo <= out[-1][1] + 1:
            if hi > out[-1][1]:
                out[-1] = (out[-1][0], hi)
        else:
            out.append((lo, hi))
    return out


def narrow(M, s, n, lo0, hi0):
    """Steps 3 and 4: turn 'm*s landed in the window' into new intervals."""
    new = []
    for a, b in M:
        r_low = max(0, ceil_div(a * s - hi0, n))
        r_high = (b * s - lo0) // n
        for r in range(r_low, r_high + 1):
            lo = max(a, ceil_div(lo0 + r * n, s))
            hi = min(b, (hi0 + r * n) // s)
            if lo <= hi:
                new.append((lo, hi))
    return merge(new)


def attack(n, e, ct, oracle, max_rounds=20000):
    """Bleichenbacher's algorithm.

    Returns (m, rounds, ok, first_s, first_calls, total_calls). The calls are
    counted inside this function, not read from the oracle, so the split is the
    attack's own arithmetic: how many questions it spent finding the first
    accepted ciphertext, and how many it spent turning that into the message.
    The page used to state that split without printing it.
    """
    calls = 0

    def ask(c):
        nonlocal calls
        calls += 1
        return oracle(c)

    k = (n.bit_length() + 7) // 8
    B = 1 << (8 * (k - 2))
    lo0, hi0 = 2 * B, 3 * B - 1

    # Step 2a: first s that makes the ciphertext look padded.
    s = ceil_div(n, 3 * B)
    while not ask((pow(s, e, n) * ct) % n):
        s += 1
        if s > hi0:
            return None, 0, False, None, calls, calls
    first_s = s
    first_calls = calls
    # Step 3/4 with that s. Do NOT clamp the answer to [2B, 3B-1] here: the
    # window the accepted s proves is m*s in [2B + r*n, 3B-1 + r*n], and for
    # these s the useful r is not 0. My first version intersected with the
    # original interval only, got an empty set, and crashed one line later.
    M = narrow([(lo0, hi0)], s, n, lo0, hi0)

    for round_no in range(max_rounds):
        if len(M) > 1:
            # Step 2c: several intervals left, walk s up one at a time.
            s += 1
            while not ask((pow(s, e, n) * ct) % n):
                s += 1
        else:
            # Step 2b: one interval, compute the smallest s worth asking about.
            a, b = M[0]
            r = ceil_div(2 * (b * s - lo0), n)
            found = False
            while not found:
                s_low = ceil_div(lo0 + r * n, b)
                s_high = (hi0 + r * n) // a
                s = s_low
                while s <= s_high:
                    if ask((pow(s, e, n) * ct) % n):
                        found = True
                        break
                    s += 1
                if not found:
                    r += 1
                if s > hi0 * 1000:
                    return None, round_no, False, first_s, first_calls, calls

        M = narrow(M, s, n, lo0, hi0)
        if not M:
            return None, round_no, False, first_s, first_calls, calls
        if len(M) == 1 and M[0][0] == M[0][1]:
            return M[0][0], round_no + 1, True, first_s, first_calls, calls
    return None, max_rounds, False, first_s, first_calls, calls


CHECKS = []


def check(label, ok, note=""):
    CHECKS.append(bool(ok))
    pad_to = max(1, 36 - len(label))
    print(f"{label}{' ' * pad_to}match={ok}" + (f"   ({note})" if note else ""))


def run(n, d, ct, k):
    return attack(n, E, ct, make_oracle(n, d, k))


def main():
    n, d = gen_key()
    k = (n.bit_length() + 7) // 8
    block = pad(MSG, k)
    m = int.from_bytes(block, "big")
    ct = pow(m, E, n)

    print(f"modulus bit length                 {n.bit_length()}")
    print(f"modulus                            {n:064x}")
    print(f"public exponent                    {E}")
    print(f"ciphertext                         {ct.to_bytes(k, 'big').hex()}")
    print(f"padded block                       {block.hex()}")
    print()

    oracle = make_oracle(n, d, k)
    check("oracle says the real ciphertext is padded", oracle(ct))
    recovered, rounds, ok, first_s, first_calls, calls = run(n, d, ct, k)

    got = b"" if recovered is None else recovered.to_bytes(k, "big")
    print(f"recovered block                    {got.hex()}")
    print(f"rounds                             {rounds}")
    print(f"oracle calls                       {calls}")
    print(f"first accepted s                   {first_s}")
    print(f"first search questions             {first_calls}")
    print(f"recovery questions                 {calls - first_calls}")
    print()

    check("attack converged on one integer", ok)
    check("recovered block is byte-exact", got == block)
    check("recovered integer re-encrypts", recovered is not None and pow(recovered, E, n) == ct)

    # Control 1: an oracle that always says yes tells you nothing. It must not
    # hand back the message; if it did, the answers would not be doing work.
    #
    # Atsu's cold read, 2026-10-31: "not the message" is only half a control.
    # A number outside [2B, 3B-1] would be rejected by any server, so beating it
    # proves nothing about the attack. The control has to land inside the legal
    # window and still be wrong. Both halves are printed, and the full hex.
    B = 1 << (8 * (k - 2))
    naive, nrounds, nok, _, _, _ = attack(n, E, ct, lambda c: True, max_rounds=400)
    naive_bytes = b"" if naive is None else naive.to_bytes(k, "big")
    check("always-yes oracle does not recover it", naive_bytes != block,
          f"returned {naive_bytes.hex()} after {nrounds} rounds")
    check("always-yes answer is a legal block",
          naive is not None and 2 * B <= naive < 3 * B,
          f"2B <= x < 3B on {k} bytes")

    # Control 2: determinism. Same key, same run, same bytes.
    again, a_rounds, a_ok, _, _, _ = run(n, d, ct, k)
    check("second run is identical", again == recovered and a_rounds == rounds)

    print()
    print(f"{sum(CHECKS)} passed, {len(CHECKS) - sum(CHECKS)} failed")


if __name__ == "__main__":
    main()
