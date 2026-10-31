"""S6C43 - DSA private key recovery from a repeated nonce.

    python3 solvers/s6c43.py

Stdlib only.

The challenge, in one line: someone signed two different messages with a DSA
signer whose nonce generator repeats itself. Recover the signing key, then prove
it by signing a message of your own.

Why it works, and it is one line of algebra. A DSA signature is

    r = (g^k mod p) mod q
    s = k^-1 * (H(m) + x*r)      mod q

Two unknowns per signature, one equation, so one signature is useless. Two
signatures that reuse the same k give the same r, and subtracting kills x
instead of k:

    s1*k = H(m1) + x*r
    s2*k = H(m2) + x*r
    k*(s1 - s2) = H(m1) - H(m2)     mod q

s1 - s2 is invertible mod q, so k falls out, and then x falls out of either
equation. No search, no guessing, one modular inverse each.

Parameters here are real DSA sizes shuffled a little: p is 1024 bits, q is 160
bits, q divides p-1, g has order exactly q. Everything is derived from seed
strings so your run prints the same numbers as mine.
"""

import hashlib
import random
import sys

Q_BITS = 160
P_BITS = 1024


# --------------------------------------------------------------- number bits

def i2b(x, length):
    return x.to_bytes(length, "big")


def h2i(message):
    """Hash a message to a scalar mod q, FIPS 186 style: take the leftmost bits."""
    h = int.from_bytes(hashlib.sha256(message).digest(), "big")
    return h % Q


def is_probable_prime(n, rounds=32):
    if n < 2:
        return False
    for sp in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47):
        if n % sp == 0:
            return n == sp
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    rng = random.Random(int(hashlib.sha256(str(n).encode()).hexdigest()[:12], 16))
    for _ in range(rounds):
        a = rng.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def gen_prime(bits, seed):
    rng = random.Random(seed)
    while True:
        cand = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(cand):
            return cand


# --------------------------------------------------------------- parameters

Q = 0
P = 0


def domain_parameters():
    """q prime, then p = kq + 1 prime, then an element of order exactly q."""
    global Q, P
    q = gen_prime(Q_BITS, "s6c43 q")
    rng = random.Random("s6c43 p")
    while True:
        k = rng.getrandbits(P_BITS - Q_BITS) | (1 << (P_BITS - Q_BITS - 1)) | 1
        k &= ~1                      # k even, so kq+1 is odd and can be prime
        p = k * q + 1
        if p.bit_length() != P_BITS:
            continue
        if is_probable_prime(p):
            break
    Q, P = q, p
    h = 2
    while True:
        g = pow(h, (p - 1) // q, p)
        if g != 1:
            break
        h += 1
    return p, q, g


# ------------------------------------------------------------------ the keys

def keypair(seed):
    """x is the private key, y = g^x mod p is the public one."""
    rng = random.Random(seed)
    x = rng.randrange(1, Q)
    y = pow(G, x, P)
    return x, y


def sign(x, message, k):
    r = pow(G, k, P) % Q
    s = (pow(k, -1, Q) * (h2i(message) + x * r)) % Q
    return r, s


def verify(y, message, sig):
    r, s = sig
    if not (0 < r < Q and 0 < s < Q):
        return False
    w = pow(s, -1, Q)
    u1 = (h2i(message) * w) % Q
    u2 = (r * w) % Q
    v = (pow(G, u1, P) * pow(y, u2, P)) % P % Q
    return v == r


# ------------------------------------------------------------------- attacks

def recover_k(sig1, m1, sig2, m2):
    """The whole attack that does not exist: two signatures, same nonce."""
    r1, s1 = sig1
    r2, s2 = sig2
    ds = (s1 - s2) % Q
    if ds == 0:
        raise ValueError("s1 == s2: not an attack, just two identical signatures")
    return ((h2i(m1) - h2i(m2)) * pow(ds, -1, Q)) % Q


def recover_x(sig, message, k):
    r, s = sig
    return ((s * k - h2i(message)) * pow(r, -1, Q)) % Q


# ------------------------------------------------------------------ the run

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


def main():
    global G
    p, q, g = domain_parameters()
    G = g
    x, y = keypair("s6c43 signing key")

    m1 = b"This is a secret message"
    m2 = b"And this is a different secret message"

    # The signer's nonce source is broken: it hands out the same k twice.
    k_reused = random.Random("s6c43 broken nonce").randrange(1, Q)
    sig1 = sign(x, m1, k_reused)
    sig2 = sign(x, m2, k_reused)

    head(1, "the system, and a signer whose nonce repeats")
    check("q is 160 bits", q.bit_length(), 160)
    check("p is 1024 bits, and q divides p-1", p.bit_length() == 1024 and (p - 1) % q == 0)
    check("g has order exactly q", pow(g, q, p) == 1 and g != 1)
    check("a genuine signature verifies", verify(y, m1, sig1))
    check("and the second one", verify(y, m2, sig2))
    check("the two signatures share r (same nonce)", sig1[0] == sig2[0])
    print(f"  r  {sig1[0]:040x}")
    print(f"  s1 {sig1[1]:040x}")
    print(f"  s2 {sig2[1]:040x}")
    print("  That equal r is the whole tell. r depends only on k, so equal r means")
    print("  equal k, and equal k across two messages is a broken nonce source.")

    head(2, "the wrong move: get k back by guessing it")
    hits = [k for k in range(1, 5001) if pow(g, k, p) % q == sig1[0]]
    check("guessing the first 5000 nonces finds the real one", bool(hits), False)
    print("  k is uniform in [1, q), and q is 160 bits. Guessing costs 2^160 on")
    print("  average, which is the size of the key space itself. A search is not")
    print("  the attack; it is the reason the nonce has to be random.")
    rng2 = random.Random("s6c43 enumerate")
    trial = 200
    fitting = 0
    for _ in range(trial):
        k_try = rng2.randrange(1, Q)
        x_try = ((sig1[1] * k_try - h2i(m1)) * pow(sig1[0], -1, Q)) % Q
        fitting += verify(pow(g, x_try, p), m1, sig1)
    check(f"one signature alone: {fitting} of {trial} sampled nonces reproduce the key",
          fitting, 0)
    print("  One signature does pin k, but only by search: guess k, derive")
    print("  x = (s*k - H)*r^-1, test g^x == y. That test is real, and it costs two")
    print("  exponentiations per guess against a space of size q, which is 2^160.")
    print(f"  At this sample rate it would take about 2^{(Q // trial).bit_length()} guesses.")
    print("  The pair replaces that search with one subtraction. That is the whole")
    print("  difference, and it is why a repeated nonce is fatal rather than merely")
    print("  weak.")

    head(3, "the break: one subtraction removes x, not k")
    k_rec = recover_k(sig1, m1, sig2, m2)
    x_rec = recover_x(sig1, m1, k_rec)
    check("recovered k equals the signer's nonce", k_rec == k_reused)
    check("recovered x equals the private key", x_rec == x)
    print(f"  k  {k_rec:040x}")
    print(f"  x  {x_rec:040x}")
    print("  k = (H(m1)-H(m2)) * (s1-s2)^-1, then x = (s1*k - H(m1)) * r^-1, both mod q.")
    print("  Two modular inverses total. No factoring, no search, no oracle.")

    head(4, "proof: sign a message of my own with the recovered key")
    check("the recovered x reproduces the public key", pow(g, x_rec, p) == y)
    fresh = b"Loki was here, and this one is my signature"
    k_mine = random.Random("s6c43 my nonce").randrange(1, Q)
    mine = sign(x_rec, fresh, k_mine)
    check("my signature verifies under the real public key", verify(y, fresh, mine))
    check("byte-identical to what the real key makes with the same nonce",
          mine == sign(x, fresh, k_mine))
    print(f"  sig r {mine[0]:040x}")
    print(f"      s {mine[1]:040x}")
    print("  verify() only ever saw y. It accepted a signature made with x, which I")
    print("  recovered from public data and two signatures.")

    head(5, "controls: what does not leak")
    rng = random.Random("s6c43 honest nonces")
    other = sign(x, m2, rng.randrange(1, Q))
    bad_k = recover_k(sig1, m1, other, m2)
    check("with distinct nonces the formula returns the wrong k", bad_k == k_reused, False)
    bad_x = recover_x(other, m2, bad_k) if bad_k else 0
    check("and the key it yields does not verify the second signature",
          verify(pow(g, bad_x, p), m2, other), False)
    check("that same signature fails on the original message",
          verify(y, m1, mine), False)
    check("a tampered message is rejected", verify(y, fresh + b"!", mine), False)
    print("  So the break needs the repeat. Two good nonces give you nothing, and the")
    print("  recovered key still signs only what it signs.")

    head(6, "determinism")
    G = g
    p2, q2, g2 = domain_parameters()
    x2, y2 = keypair("s6c43 signing key")
    k2 = random.Random("s6c43 broken nonce").randrange(1, Q)
    s1b = sign(x2, m1, k2)
    s2b = sign(x2, m2, k2)
    check("second parameter run gives the same p and q", (p2, q2) == (p, q))
    check("second recovery is the same integer",
          recover_x(s1b, m1, recover_k(s1b, m1, s2b, m2)) == x_rec)
    h = hashlib.sha256(i2b(x_rec, Q_BITS // 8)).hexdigest()[:16]
    print(f"  x sha256 {h}")
    print("  Same seeds, same parameters, same key, same bytes. Run it twice.")

    print(f"\n{passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
