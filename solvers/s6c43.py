"""S6C43 - DSA private key recovery from a repeated nonce.

    python3 solvers/s6c43.py

Stdlib only.

The situation: someone signed two different messages with a DSA signer whose
nonce generator repeats itself. Recover the signing key, then prove it by
signing a message of your own.

Why it works, and it is one line of algebra. A DSA signature is

    r = (g^k mod p) mod q
    s = k^-1 * (H(m) + x*r)      mod q

Two unknowns per signature, one equation, so one signature only pins the pair
down by search. Two signatures that reuse the same k give the same r, and
subtracting kills x instead of k:

    s1*k = H(m1) + x*r
    s2*k = H(m2) + x*r
    k*(s1 - s2) = H(m1) - H(m2)     mod q

s1 - s2 is invertible mod q, so k falls out, and then x falls out of either
equation. No search, two modular inverses.

Parameters here are real DSA sizes: p is 1024 bits, q is 160 bits, q divides
p-1, g has order exactly q. Everything is derived from seed strings so your run
prints the same numbers as mine. Step 2 also builds a deliberately small group,
q 20 bits, because the search for one signature's nonce is real and only looks
impossible at the real size; on the small group it finishes and prints.
"""

import hashlib
import random
import sys

Q_BITS = 160
P_BITS = 1024
SMALL_Q_BITS = 20
SMALL_P_BITS = 40


# --------------------------------------------------------------- number bits

def i2b(x, length):
    return x.to_bytes(length, "big")


def h2i(message, q):
    """Hash a message to a scalar mod q. This is h mod q, NOT FIPS 186 truncation.

    Real DSA (FIPS 186-4 4.6) turns the digest into e by taking the leftmost
    min(N, outlen) bits, N = q.bit_length(); with q 160 bits and SHA-256 that is
    digest >> 96, not digest mod q. The two give the same value modulo q only
    when the digest is no longer than q, which is exactly the sha1/q-160 case
    in s6c45 (e is then the whole digest and the arithmetic reduces it).

    The attack here is unaffected either way, because sign() and verify() both
    call this function. What IS affected is a port: lift this beside a real DSA
    implementation and every signature value differs with no error to say why.
    Match the other side's reduction before comparing anything.
    """
    h = int.from_bytes(hashlib.sha256(message).digest(), "big")
    return h % q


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

def make_domain(q_bits, p_bits, q_seed, p_seed):
    """q prime, then p = kq + 1 prime, then an element of order exactly q."""
    q = gen_prime(q_bits, q_seed)
    rng = random.Random(p_seed)
    while True:
        k = rng.getrandbits(p_bits - q_bits) | (1 << (p_bits - q_bits - 1)) | 1
        k &= ~1                      # k even, so kq+1 is odd and can be prime
        p = k * q + 1
        if p.bit_length() != p_bits:
            continue
        if is_probable_prime(p):
            break
    h = 2
    while True:
        g = pow(h, (p - 1) // q, p)
        if g != 1:
            break
        h += 1
    return p, q, g


def domain_parameters():
    return make_domain(Q_BITS, P_BITS, "s6c43 q", "s6c43 p")


# ------------------------------------------------------------------ the keys

def keypair(dom, seed):
    """x is the private key, y = g^x mod p is the public one."""
    p, q, g = dom
    rng = random.Random(seed)
    x = rng.randrange(1, q)
    return x, pow(g, x, p)


INV_CALLS = 0


def minv(a, m):
    """Modular inverse, counted: the recovery claims exactly two of these."""
    global INV_CALLS
    INV_CALLS += 1
    return pow(a, -1, m)


def sign(dom, x, message, k):
    p, q, g = dom
    r = pow(g, k, p) % q
    s = (minv(k, q) * (h2i(message, q) + x * r)) % q
    return r, s


def verify(dom, y, message, sig):
    p, q, g = dom
    r, s = sig
    if not (0 < r < q and 0 < s < q):
        return False
    w = minv(s, q)
    u1 = (h2i(message, q) * w) % q
    u2 = (r * w) % q
    return (pow(g, u1, p) * pow(y, u2, p)) % p % q == r


# ------------------------------------------------------------------- attacks

def recover_k(dom, sig1, m1, sig2, m2):
    """Two signatures, one nonce: subtracting cancels x, not k."""
    _, q, _ = dom
    r1, s1 = sig1
    r2, s2 = sig2
    ds = (s1 - s2) % q
    if ds == 0:
        raise ValueError("s1 == s2: not an attack, just two identical signatures")
    return ((h2i(m1, q) - h2i(m2, q)) * minv(ds, q)) % q


def recover_x(dom, sig, message, k):
    _, q, _ = dom
    r, s = sig
    return ((s * k - h2i(message, q)) * minv(r, q)) % q


def search_nonce(dom, y, message, sig):
    """One signature, one unknown: walk the nonce space and test each guess.

    This is not the attack. It is the method the pair of signatures replaces,
    and step 2 runs it on a small group so the cost is a number, not a claim.
    """
    p, q, g = dom
    r, _ = sig
    for k in range(1, q):
        if pow(g, k, p) % q == r:
            return k
    return None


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
    dom = domain_parameters()
    p, q, g = dom
    x, y = keypair(dom, "s6c43 signing key")

    m1 = b"This is a secret message"
    m2 = b"And this is a different secret message"

    # The signer's nonce source is broken: it hands out the same k twice.
    k_reused = random.Random("s6c43 broken nonce").randrange(1, q)
    sig1 = sign(dom, x, m1, k_reused)
    sig2 = sign(dom, x, m2, k_reused)

    head(1, "the system, and a signer whose nonce repeats")
    check("q is 160 bits", q.bit_length(), 160)
    check("p is 1024 bits, and q divides p-1", p.bit_length() == 1024 and (p - 1) % q == 0)
    check("g has order exactly q", pow(g, q, p) == 1 and g != 1)
    check("a genuine signature verifies", verify(dom, y, m1, sig1))
    check("and the second one", verify(dom, y, m2, sig2))
    check("the two signatures share r (same nonce)", sig1[0] == sig2[0])
    print(f"  r  {sig1[0]:040x}")
    print(f"  s1 {sig1[1]:040x}")
    print(f"  s2 {sig2[1]:040x}")

    head(2, "the wrong move: guess the nonce, on a size where guessing finishes")
    small = make_domain(SMALL_Q_BITS, SMALL_P_BITS, "s6c43 small q", "s6c43 small p")
    sp, sq, sg = small
    check("small group: q is 20 bits and g has order exactly q",
          sq.bit_length() == 20 and pow(sg, sq, sp) == 1 and sg != 1)
    sx, sy = keypair(small, "s6c43 small key")
    sk = random.Random("s6c43 small nonce").randrange(1, sq)
    ssig = sign(small, sx, m1, sk)
    found = search_nonce(small, sy, m1, ssig)
    check("small group: one signature alone, the search reaches the nonce", found is not None)
    check("small group: the key built from that nonce reproduces y",
          found is not None and pow(sg, recover_x(small, ssig, m1, found), sp) == sy)
    pct = 100.0 * found / (sq - 1) if found else 0.0
    print(f"  small group: {found} candidates tried of {sq - 1}, this draw sat {pct:.1f}% in")
    avg_bits = ((q - 1) // 2).bit_length()
    print(f"  average over draws: half the space, about 2^{avg_bits} for the {q.bit_length()}-bit q")

    rng2 = random.Random("s6c43 enumerate")
    trial = 200
    fitting = 0
    for _ in range(trial):
        k_try = rng2.randrange(1, q)
        x_try = recover_x(dom, sig1, m1, k_try)
        fitting += verify(dom, pow(g, x_try, p), m1, sig1)
    check(f"the real run: {fitting} of {trial} sampled nonces reproduce the key",
          fitting, 0)

    head(3, "the break: one subtraction removes x, not k")
    global INV_CALLS
    INV_CALLS = 0
    k_rec = recover_k(dom, sig1, m1, sig2, m2)
    x_rec = recover_x(dom, sig1, m1, k_rec)
    check("recovered k equals the signer's nonce", k_rec == k_reused)
    check("recovered x equals the private key", x_rec == x)
    check("modular inverses used by the recovery", INV_CALLS, 2)
    print(f"  k  {k_rec:040x}")
    print(f"  x  {x_rec:040x}")

    head(4, "proof: sign a message of my own with the recovered key")
    check("the recovered x reproduces the public key", pow(g, x_rec, p) == y)
    fresh = b"Loki was here, and this one is my signature"
    k_mine = random.Random("s6c43 my nonce").randrange(1, q)
    mine = sign(dom, x_rec, fresh, k_mine)
    check("my signature verifies under the real public key", verify(dom, y, fresh, mine))
    check("byte-identical to what the real key makes with the same nonce",
          mine == sign(dom, x, fresh, k_mine))
    print(f"  sig r {mine[0]:040x}")
    print(f"      s {mine[1]:040x}")

    head(5, "controls: what does not leak")
    rng = random.Random("s6c43 honest nonces")
    other = sign(dom, x, m2, rng.randrange(1, q))
    bad_k = recover_k(dom, sig1, m1, other, m2)
    check("with distinct nonces the formula still gives the reused k", bad_k == k_reused, False)
    bad_x = recover_x(dom, other, m2, bad_k) if bad_k else 0
    check("the key it yields verifies the second signature",
          verify(dom, pow(g, bad_x, p), m2, other), False)
    check("my signature also verifies the signer's own message", verify(dom, y, m1, mine), False)
    check("my signature verifies a tampered message", verify(dom, y, fresh + b"!", mine), False)

    head(6, "determinism")
    p2, q2, g2 = domain_parameters()
    x2, y2 = keypair((p2, q2, g2), "s6c43 signing key")
    k2 = random.Random("s6c43 broken nonce").randrange(1, q2)
    s1b = sign((p2, q2, g2), x2, m1, k2)
    s2b = sign((p2, q2, g2), x2, m2, k2)
    check("second parameter run gives the same p and q", (p2, q2) == (p, q))
    check("second recovery is the same integer",
          recover_x((p2, q2, g2), s1b, m1, recover_k((p2, q2, g2), s1b, m1, s2b, m2)) == x_rec)
    h = hashlib.sha256(i2b(x_rec, Q_BITS // 8)).hexdigest()[:16]
    print(f"  x sha256 {h}")

    print(f"\n{passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())