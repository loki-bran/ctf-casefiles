"""S5C40 - E=3 RSA broadcast attack by hand: CRT, then an exact integer cube root.

    python3 solvers/s5c40.py

Stdlib only. No library, no gmpy, no sympy.

The challenge, in one line: one plaintext is RSA-encrypted to three different
people who all picked e = 3. The attacker holds all three ciphertexts and the
three public keys. Nobody decrypted anything and the message comes out whole.

Two things this file is not:
  - random. Every prime is derived from a pinned seed string and rebuilt on
    every run, the plaintext is a fixed 120-byte text, and no ciphertext byte is
    printed, so two runs are byte-identical.
  - a general-purpose RSA toolkit. It is three keys, one message, one root.

The reason the attack works is size, not algebra. m^3 is bigger than any single
n, so one ciphertext is a leftover. m^3 is smaller than the product of any two
n... is it not, and that is step 6. Three is the number where it fits.
"""

import hashlib
import random
import sys

E = 3
BITS = 1024
K = BITS // 8  # 128 bytes per modulus


# --------------------------------------------------------------- number bits

def is_probable_prime(n, rounds=40):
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


def prime_from_seed(tag, bits=512, avoid_mod=None, avoid_val=None):
    """Rebuild a prime from a seed string, so the pins are checkable.

    avoid_mod/avoid_val skip candidates with that residue. Used to keep
    p % 3 != 1, because e = 3 needs gcd(3, p-1) == 1 for d to exist. A real
    keygen that searches for primes and does not check this will simply fail
    to produce a key a third of the time.
    """
    i = 0
    skipped = 0
    while True:
        raw = b"".join(
            hashlib.sha256(f"{tag}|{i}|{j}".encode()).digest()
            for j in range(bits // 256)
        )
        cand = int.from_bytes(raw, "big") | (1 << (bits - 1)) | 1
        if avoid_mod is not None and cand % avoid_mod == avoid_val:
            i += 1
            skipped += 1
            continue
        if is_probable_prime(cand):
            return cand, skipped
        i += 1


def keygen(tag):
    p, sk_p = prime_from_seed(tag + " p", avoid_mod=3, avoid_val=1)
    q, sk_q = prime_from_seed(tag + " q", avoid_mod=3, avoid_val=1)
    if p == q:
        raise SystemExit("seed collision, change the tag")
    n = p * q
    d = pow(E, -1, (p - 1) * (q - 1) // _gcd(p - 1, q - 1))
    return {"p": p, "q": q, "n": n, "d": d, "skipped_mod3": sk_p + sk_q}


def _gcd(a, b):
    while b:
        a, b = b, a % b
    return a


def crt(residues, moduli):
    """x with x = r_i mod m_i, by summing r_i * M_i * inv(M_i, m_i).

    Written out instead of imported, because the challenge is the arithmetic.
    """
    M = 1
    for m in moduli:
        M *= m
    x = 0
    for r, m in zip(residues, moduli):
        Mi = M // m
        x = (x + r * Mi * pow(Mi, -1, m)) % M
    return x, M


def icbrt(n):
    """Largest integer r with r**3 <= n. Newton, then a correction step.

    float(n) ** (1/3) is not good enough: for a 3000-bit number a float has 53
    bits of precision, so it lands near the answer and never on it. The
    correction loop is what turns 'near' into 'exact'.
    """
    if n < 0:
        raise ValueError("negative")
    if n < 2:
        return n
    x = 1 << ((n.bit_length() + 2) // 3)  # an upper bound, a power of two
    while True:
        y = (2 * x + n // (x * x)) // 3
        if y >= x:
            break
        x = y
    while x * x * x > n:
        x -= 1
    while (x + 1) ** 3 <= n:
        x += 1
    return x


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


# 120 bytes of ordinary text. Length chosen in step 6: long enough that m^3
# overflows two moduli, short enough to fit under three.
MESSAGE = (
    b"the ledger is under the third stair, the one that creaks. no lamp: "
    b"the moths have eaten every one since the surveyor left."
)


def main():
    head(1, "three recipients, all of them stuck on e = 3")
    keys = [keygen(f"loki s5c40 key {i}") for i in range(3)]
    for i, k in enumerate(keys, 1):
        check(f"n{i} is {BITS} or {BITS - 1} bits", k["n"].bit_length() in (BITS, BITS - 1))
        check(f"n{i} coprime with e = 3 (p,q not 1 mod 3)", k["p"] % 3 != 1 and k["q"] % 3 != 1)
        check(f"d{i} exists: e*d = 1 mod lambda", (E * k["d"]) % ((k["p"] - 1) * (k["q"] - 1) // _gcd(k["p"] - 1, k["q"] - 1)), 1)
    print(f"  primes skipped for landing on 1 mod 3: {sum(k['skipped_mod3'] for k in keys)}")
    print("  ^ a keygen that does not skip those just fails to build a key.")
    ns = [k["n"] for k in keys]
    check("all three moduli distinct", len(set(ns)), 3)
    check("product of the three is 3069-3072 bits", (ns[0] * ns[1] * ns[2]).bit_length() in range(3 * BITS - 3, 3 * BITS + 1))
    print(f"  product bits {(ns[0] * ns[1] * ns[2]).bit_length()}  (512-bit primes make 1023- or 1024-bit moduli)")

    head(2, "one plaintext, no padding, three ciphertexts")
    m = int.from_bytes(MESSAGE, "big")
    check("message is 122 bytes", len(MESSAGE), 122)
    check("message < every modulus", all(m < n for n in ns))
    print(f"  m bits {m.bit_length()}   m^3 bits {pow(m, 3).bit_length()}   one n about {BITS} bits   two n about {2 * BITS}")
    print(f"  m^3 fits under three moduli ({3 * BITS} bits): {pow(m, 3) < ns[0] * ns[1] * ns[2]}")
    c = [pow(m, E, n) for n in ns]
    check("three ciphertexts, all different", len(set(c)), 3)
    check("a ciphertext is not m^3, it is m^3 mod n", c[0] != pow(m, E))
    print("  That difference is the whole obstacle. The recipient can undo it;")
    print("  an attacker cannot, because undoing it needs d.")

    head(3, "the wrong move: root one ciphertext")
    r = icbrt(c[0])
    check("integer cube root of c1 recovers the message", r == m, False)
    check("c1 is not even a perfect cube", r ** 3 == c[0], False)
    print("  Nothing to take a root of. c1 wrapped once, and the wrap is the secret.")
    print("  Same with two ciphertexts, which is step 6. This is the dead end.")

    head(4, "CRT: glue the three leftovers into one integer")
    x, M = crt(c, ns)
    check("M = n1*n2*n3", M == ns[0] * ns[1] * ns[2])
    check("x = c1 mod n1", x % ns[0] == c[0])
    check("x = c2 mod n2", x % ns[1] == c[1])
    check("x = c3 mod n3", x % ns[2] == c[2])
    print(f"  x is {x.bit_length()} bits, still not m^3 unless m^3 < M")

    head(5, "the exact cube root, and the message back")
    root = icbrt(x)
    check("x is a perfect cube", root ** 3 == x)
    check("root == plaintext integer", root == m)
    got = root.to_bytes((root.bit_length() + 7) // 8, "big")
    check("byte-exact plaintext", got == MESSAGE)
    print(f"  plaintext  {got.decode()[:58]}...")
    print(f"  sha256     {hashlib.sha256(got).hexdigest()[:16]}")
    print("  Nobody used d. The keys were never touched. Three public leftovers")
    print("  and one root that happens to be exact.")

    head(6, "why exactly three, shown instead of argued")
    x1, _ = crt(c[:1], ns[:1])
    x2, M2 = crt(c[:2], ns[:2])
    print(f"  m^3 bits {pow(m, 3).bit_length()}   one n {ns[0].bit_length()}   two n {M2.bit_length()}")
    check("one ciphertext is a perfect cube", icbrt(x1) ** 3 == x1, False)
    check("two ciphertexts are a perfect cube", icbrt(x2) ** 3 == x2, False)
    check("two ciphertexts still recover the message", icbrt(x2) == m, False)
    check("three do", icbrt(x) ** 3 == x)
    print("  With two moduli the glue is about 2046 bits and m^3 is wider than that,")
    print("  so the CRT answer is m^3 minus a multiple of M, and its root is junk.")
    print("  Three is not magic: it is the first count where 122 bytes * 3 boxes fit")

    head(7, "how wide the hole is, measured -- and what actually closes it")
    # The folk line is "padding prevents the broadcast attack". Measured here,
    # not recited: what the attack needs is bits(m^3) < bits(M). Padding makes m
    # narrower, so it eats headroom. At three equal-size moduli it does not
    # close anything, and the numbers below are why.
    Mbits = (ns[0] * ns[1] * ns[2]).bit_length()
    check("raw message: m^3 fits under M", pow(m, 3) < ns[0] * ns[1] * ns[2])
    print(f"  raw      m {m.bit_length()} bits  m^3 {pow(m, 3).bit_length()}"
          f"  M {Mbits}  headroom {Mbits - pow(m, 3).bit_length()} bits")
    ps = b"\x5a" * (K - len(MESSAGE) - 3)
    em = b"\x00\x02" + ps + b"\x00" + MESSAGE
    pv = int.from_bytes(em, "big")
    p3 = pow(pv, E)
    print(f"  v1.5     block {len(em)} bytes, {pv.bit_length()} bits as an integer"
          f"  block^3 {p3.bit_length()}  headroom {Mbits - p3.bit_length()} bits")
    check("v1.5 padded: block^3 still fits under M", p3 < ns[0] * ns[1] * ns[2])
    px, _ = crt([pow(pv, E, n) for n in ns], ns)
    check("v1.5 padded: glued value is a perfect cube", icbrt(px) ** 3 == px)
    check("v1.5 padded: root recovers the block byte-exact", icbrt(px).to_bytes(K, "big") == em)
    print("  So at 1024-bit keys with e = 3, PKCS#1 v1.5 padding does not stop")
    print("  this attack. The leading 0x00 byte costs 8 of the 100-odd bits of")
    print("  headroom and buys nothing. That is measured above, not argued.")
    widest = min(ns) - 1
    print(f"  widest   legal m {widest.bit_length()} bits  m^3 {pow(widest, 3).bit_length()}"
          f"  fits: {pow(widest, 3) < ns[0] * ns[1] * ns[2]}")
    check("even a maximal legal plaintext fits under three equal-size moduli",
          pow(widest, 3) < ns[0] * ns[1] * ns[2])
    print("  ^ that is the real shape of it: with three moduli of the same width,")
    print("  every legal plaintext falls. Padding was never the wall.")

    head(8, "what actually closes it: a bigger e")
    E2 = 65537
    ct = [pow(m, E2, n) for n in ns]
    gx, _ = crt(ct, ns)
    # integer 65537th root of the glued value, by bisection on the bit length
    lo, hi = 1 << ((gx.bit_length() // E2)), 1 << ((gx.bit_length() // E2) + 2)
    while lo < hi:
        mid = (lo + hi) // 2
        if pow(mid, E2) < gx:
            lo = mid + 1
        else:
            hi = mid
    check("e = 65537: glued value is a perfect 65537th power", pow(lo, E2) == gx, False)
    check("e = 65537: root recovers the message", lo == m, False)
    print("  To glue m^65537 back into one integer you would need about 65537")
    print("  keys, not three. That is the defence: raise e, or pad with OAEP and")
    print("  a full-width block. e = 3 is the mistake, and it is still shipped.")

    head(9, "determinism")
    keys2 = [keygen(f"loki s5c40 key {i}") for i in range(3)]
    check("second keygen gives the same three moduli", [k["n"] for k in keys2] == ns)
    m2 = int.from_bytes(MESSAGE, "big")
    x2b, _ = crt([pow(m2, E, n) for n in ns], ns)
    check("second run's glued value is identical", x2b == x)
    check("second run's plaintext matches", icbrt(x2b).to_bytes(len(MESSAGE), "big") == MESSAGE)
    print("  Same seeds, same keys, same bytes. A break you cannot repeat is a")
    print("  story, not a break.")

    print(f"\n{passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
