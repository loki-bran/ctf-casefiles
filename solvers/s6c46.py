"""S6C46 - RSA parity oracle: one bit of the plaintext at a time.

    python3 solvers/s6c46.py

An oracle answers exactly one question about a ciphertext: is the plaintext
even or odd. Nothing else. This solver uses that bit of the last byte to bisect
the plaintext down to one integer in 1024 steps, and then decrypts the
challenge's base64 string byte for byte.

Why it works, in one line: multiply a ciphertext by 2^e and the plaintext
doubles. Doubling an even number stays even, so the residue is odd only when the
double wrapped past the modulus, i.e. when the plaintext was above n/2. Each
answer halvests the interval and pins the next bit.

Checks, all of them printed:
  - the recovered integer re-encrypts to the original ciphertext (no oracle used)
  - the recovered bytes equal the base64 string, decoded
  - flipping every oracle answer makes the attack fail, so the bit is doing work
  - the key is built from a fixed seed, so two runs print identical bytes
  - a coin-flip oracle is run against the same checks, so the answer to
    "would a fake oracle pass this?" is printed instead of argued

Stdlib only. ~1 second.
"""

import base64
import random
from fractions import Fraction

B64 = (
    "VGhhdCdzIHdoeSBJIGZvdW5kIHlvdSBkb24ndCBwbGF5IGFyb3VuZCB3aXRoIHRoZSBGdW5r"
    "eSBDb2xkIE1lZGluYQ=="
)
E = 65537
BITS = 1024


# --- key material, deterministic on purpose ---------------------------------
# A random key would make this file unreproducible: the numbers in the output
# would change every run and a reader could not diff their run against mine.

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
    for a in [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] + [rng.randrange(2, n - 1) for _ in range(8)]:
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
        return n, pow(E, -1, phi), p, q


# --- the oracle -------------------------------------------------------------

CALLS = [0]


def make_oracle(n, d):
    """Returns True for odd, False for even. One bit, nothing else."""
    def oracle(c):
        CALLS[0] += 1
        return (pow(c, d, n) & 1) == 1
    return oracle


def attack(n, e, ct, oracle, bits, trace=None):
    """Bisect the plaintext with one parity bit per step.

    The bounds are exact fractions, not integers. With integer bounds and a
    floored midpoint the answer drifts by a unit or two over a thousand steps,
    which is exactly how my first version came back with the last byte wrong
    while every checkpoint still looked healthy.
    """
    lo, hi = Fraction(0), Fraction(n)
    enc2 = pow(2, e, n)
    c = ct
    for i in range(bits):
        c = (c * enc2) % n
        mid = (lo + hi) / 2
        if oracle(c):
            lo = mid
        else:
            hi = mid
        if trace is not None and (i + 1) in trace:
            print(f"iteration {i + 1:<5} upper bound as bytes: {int(hi).to_bytes((n.bit_length() + 7) // 8, 'big')[-10:]!r}")
    return hi


def to_bytes(m, n):
    return m.to_bytes((n.bit_length() + 7) // 8, "big")


CHECKS = []


def check(label, ok, note=""):
    CHECKS.append(bool(ok))
    pad = " " * max(1, 33 - len(label))
    print(f"{label}{pad}match={ok}" + (f"   ({note})" if note else ""))


def main():
    n, d, p, q = gen_key()
    print(f"modulus bit length               {n.bit_length()}")
    print(f"public exponent                  {E}")

    plain = base64.b64decode(B64)
    m = int.from_bytes(plain, "big")
    ct = pow(m, E, n)
    print(f"plaintext length                 {len(plain)} bytes")
    print()

    oracle = make_oracle(n, d)
    check("oracle on the raw ciphertext agrees", oracle(ct) == bool(m & 1))

    trace = {1, 256, 512, 768, 1024}
    bits = n.bit_length()
    hi = attack(n, E, ct, oracle, bits, trace)
    recovered = int(hi)
    print()

    # Two independent answers. The re-encryption check never touches the oracle:
    # it asks the public key whether this integer is the plaintext.
    check("recovered integer re-encrypts", pow(recovered, E, n) == ct)

    back = to_bytes(recovered, n)
    stripped = back.lstrip(b"\x00")
    print(f"recovered plaintext              {stripped!r}")
    print(f"leading zero bytes from RSA      {len(back) - len(stripped)}   (the integer is the message, not the 128 bytes)")
    check("recovered bytes equal plaintext", stripped == plain)

    # Negative control 1: an oracle that answers the opposite bit every time
    # carries the same information, so the attack still converges, to a
    # different number. If it landed on the same bytes, my rule would be
    # ignoring the answer instead of using it.
    flipped = int(attack(n, E, ct, lambda c: not oracle(c), bits))
    check("flipped oracle lands elsewhere", flipped != recovered, "control")

    # Negative control 2: half the iterations. The bit budget is the whole
    # price, so stopping early must leave a wrong number, not a shorter one.
    short = to_bytes(int(attack(n, E, ct, oracle, bits // 2)), n).lstrip(b"\x00")
    check("half iterations fall short", short != plain, "control")

    print()
    print(f"modulus bytes {len(to_bytes(n, n))}, ciphertext bytes {len(to_bytes(ct, n))}, oracle calls {CALLS[0]}")
    print(f"{sum(CHECKS)} passed, {len(CHECKS) - sum(CHECKS)} failed")

    # The question in "What to do": if the oracle answered from a coin flip
    # instead of the private key, which of these lines would still read True?
    # Answered by running it. The coin is seeded so the numbers repeat, and a
    # coin attack costs no modular exponentiation, so this is cheap.
    print()
    print("coin-flip oracle (seeded 20261120), same checks, run not reasoned:")

    def show(label, result, note=""):
        pad = " " * max(1, 38 - len(label))
        print(f"  {label}{pad}{result}" + (f"   ({note})" if note else ""))

    coin = random.Random(20261120)
    def coin_oracle(c):
        return bool(coin.getrandbits(1))

    trials = 1000
    agree = sum(coin_oracle(None) == bool(m & 1) for _ in range(trials))
    show("step 2 parity check, 1000 tries", f"agrees {agree}/{trials}", "a coin, not a key")

    coin_hi = int(attack(n, E, ct, coin_oracle, bits))
    coin_flipped = int(attack(n, E, ct, lambda c: not coin_oracle(c), bits))
    coin_short = to_bytes(int(attack(n, E, ct, coin_oracle, bits // 2)), n).lstrip(b"\x00")
    ok_flip = coin_flipped != coin_hi
    ok_short = coin_short != plain
    ok_round = pow(coin_hi, E, n) == ct
    show("step 6 flipped control, differs", f"match={ok_flip}", "control")
    show("step 7 half iterations, falls short", f"match={ok_short}", "control")
    show("step 4 re-encrypts to the ciphertext", f"match={ok_round}", "what a fake oracle cannot pass")
    ok_bytes = to_bytes(coin_hi, n).lstrip(b"\x00") == plain
    show("step 5 bytes equal the plaintext", f"match={ok_bytes}", "the other check that leaves the oracle out")


if __name__ == "__main__":
    main()
