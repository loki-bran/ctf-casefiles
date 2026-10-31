"""S6C45 - DSA parameter tampering: bad g, and the signature that fits every message.

    python3 solvers/s6c45.py

The client is allowed to propose the domain parameters (p, q, g). This solver
keeps the honest p and q from challenge 43 and swaps g three ways:

    g = 0     -> g^k mod p is 0 for every k, so r = 0 always
    g = p     -> same number mod p, so the same failure, one step disguised
    g = p + 1 -> g^anything mod p is 1, so the message drops out of verification

The third one is the interesting one. Because g^u1 mod p == 1, the whole u1
half of the verify equation contributes a 1 and the hash stops mattering. Pick a
z, build

    r = ((y^z) mod p) mod q
    s = r * z^-1      mod q

and (r, s) verifies against any message at all, without knowing the private key.
No x, no nonce, no signing. That is the "magic signature".

Every line is a check on a number this file printed, so you can read the run and
not have to trust the prose.
"""

import hashlib
import sys

HEX_ALLOWED = "0123456789abcdefABCDEF"


def strip_hex(s):
    return int("".join(c for c in s if c in HEX_ALLOWED), 16)


# Domain parameters from challenge 43, reused unchanged (challenge 45 says "use
# the parameters from the previous exercise").
P = strip_hex(
    "800000000000000089e1855218a0e7dac38136ffafa72eda7"
    "859f2171e25e65eac698c1702578b07dc2a1076da241c76c6"
    "2d374d8389ea5aeffd3226a0530cc565f3bf6b50929139ebe"
    "ac04f48c3c84afb796d61e5a4f9a8fda812ab59494232c7d2"
    "b4deb50aa18ee9e132bfa85ac4374d7f9091abc3d015efc87"
    "1a584471bb1"
)
Q = strip_hex("f4f47f05794b256174bba6e9b396a7707e563c5b")
G = strip_hex(
    "5958c9d3898b224b12672c0b98e06c60df923cb8bc999d119"
    "458fef538b8fa4046c8db53039db620c094c9fa077ef389b5"
    "322a559946a71903f990f1f7e0e025e2d7f7cf494aff1a047"
    "0f5b64c36b625a097f1651fe775323556fe00b3608c887892"
    "878480e99041be601a62166ca6894bdd41a7054ec89f756ba"
    "9fc95302291"
)

# A key I made up. The point of the last step is that the magic signature does
# not need this number, but signing honestly at the start does.
X = int(hashlib.sha1(b"s6c45 made-up private key").hexdigest(), 16) % Q
Y = pow(G, X, P)

_PASS = 0
_FAIL = 0


def check(label, cond):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print(f"  ok   {label}: {cond}")
    else:
        _FAIL += 1
        print(f"  FAIL {label}: {cond}")
    return bool(cond)


def h_of(msg):
    return int(hashlib.sha1(msg).hexdigest(), 16)


def sign(h, g, x, k, p=P, q=Q):
    r = pow(g, k, p) % q
    s = pow(k, -1, q) * (h + x * r) % q
    return r, s


def verify_naked(h, sig, g, y, p=P, q=Q):
    """No range check on r and s. This is the version that g = 0 kills."""
    r, s = sig
    w = pow(s, -1, q)
    u1 = h * w % q
    u2 = r * w % q
    v = (pow(g, u1, p) * pow(y, u2, p)) % p % q
    return v == r


def verify(h, sig, g, y, p=P, q=Q):
    """The same thing plus the guard every real implementation has: 0 < r,s < q."""
    r, s = sig
    if not (0 < r < q and 0 < s < q):
        return False
    w = pow(s, -1, q)
    u1 = h * w % q
    u2 = r * w % q
    v = (pow(g, u1, p) * pow(y, u2, p)) % p % q
    return v == r


def main():
    global _FAIL

    hello = b"Hello, world"
    goodbye = b"Goodbye, world"
    hh, hg = h_of(hello), h_of(goodbye)

    print()
    print("[1] baseline: honest g, two messages signed and checked")
    k1 = int(hashlib.sha1(b"s6c45 nonce 1").hexdigest(), 16) % Q
    k2 = int(hashlib.sha1(b"s6c45 nonce 2").hexdigest(), 16) % Q
    sig_h = sign(hh, G, X, k1)
    sig_g = sign(hg, G, X, k2)
    check("honest signature on 'Hello, world' verifies", verify(hh, sig_h, G, Y))
    check("honest signature on 'Goodbye, world' verifies", verify(hg, sig_g, G, Y))
    check(
        "and the Hello signature does not verify on Goodbye",
        not verify(hg, sig_h, G, Y),
    )
    print("  With a real g, a signature is tied to the message it was made for.")

    print()
    print("[2] g = 0: every signature is r = 0, and any r = 0 passes an unguarded verifier")
    bad = 0
    sig0 = sign(hh, bad, X, k1)
    r0, s0 = sig0
    check("signing under g = 0 produces r = 0", r0 == 0)
    check("the signer's own signature verifies against the naked verifier", verify_naked(hh, sig0, bad, Y))
    # Any s at all, any message: r = 0 makes the r half of verify zero.
    forged = (0, 12345)
    check("a made-up r = 0 signature verifies on 'Hello, world'", verify_naked(hh, forged, bad, Y))
    check("and the same made-up signature verifies on 'Goodbye, world'", verify_naked(hg, forged, bad, Y))
    other = (0, 987654321)
    check("a different made-up s also verifies", verify_naked(hg, other, bad, Y))
    check("the r and s range guard rejects the signer's own signature", not verify(hh, sig0, bad, Y))
    check("and every made-up one as well", not (verify(hh, forged, bad, Y) or verify(hg, other, bad, Y)))
    check("honest g still passes the guarded verifier", verify(hh, sig_h, G, Y))
    print(f"  r = 0 for every nonce: {pow(bad, k1, P) % Q == 0} and {pow(bad, k2, P) % Q == 0}")
    print("  g^k mod p is 0 for every k > 0, so r is 0 no matter what was signed.")
    print("  Verify computes u2 = r*w = 0, so y is raised to 0 and the u1 side")
    print("  is 0 as well. What is left is 0 == 0.")
    print("  Read the two lines above: the guard is what saves this. With it, the")
    print("  signer cannot produce a signature that verifies at all. Without it,")
    print("  every (0, s) on every message passes. Both are bad; they are")
    print("  different kinds of bad.")

    print()
    print("[3] g = p: the same failure, disguised as a big number")
    bad_p = P
    check("g = p is 0 mod p", bad_p % P == 0)
    sigp = sign(hh, bad_p, X, k1)
    check("signing under g = p also produces r = 0", sigp[0] == 0)
    check("a made-up r = 0 signature verifies under the naked verifier", verify_naked(hg, forged, bad_p, Y))
    check("and the guard rejects it, same as g = 0", not verify(hg, forged, bad_p, Y))
    print(f"  p mod p = {P % P}. The verifier never reduces g itself, it only")
    print("  exponentiates it, and 0 stays 0. Same hole, one line of disguise.")

    print()
    print("  g = p + 1 is 1 mod p, not 0. That is the next hole, and the range")
    print("  guard does not touch it.")

    print()
    print("[4] g = p + 1: the message leaves the equation")
    magic_g = P + 1
    check("g = p + 1 is 1 mod p", magic_g % P == 1)
    check(
        "so g^u1 mod p is 1 for a random exponent",
        pow(magic_g, 123456789, P) == 1,
    )
    # Find a z whose r is not zero. Any z works unless y^z mod p happens to be
    # a multiple of q, which is a 1-in-q event on this modulus.
    z = 2
    while True:
        r = pow(Y, z, P) % Q
        if r != 0:
            break
        z += 1
    s = r * pow(z, -1, Q) % Q
    magic = (r, s)
    check("magic r passes the range guard", 0 < r < Q)
    check("magic s passes the range guard", 0 < s < Q)
    check("magic signature verifies on 'Hello, world' (guarded verifier)", verify(hh, magic, magic_g, Y))
    check("magic signature verifies on 'Goodbye, world'", verify(hg, magic, magic_g, Y))
    check(
        "magic signature verifies on a message neither of us signed",
        verify(h_of(b"attack at dawn, signed by nobody"), magic, magic_g, Y),
    )
    check(
        "the magic signature is not the honest one (no x, no nonce used)",
        magic != sig_h and magic != sig_g,
    )
    virt = (pow(magic_g, 0, P) * pow(Y, r * pow(s, -1, Q) % Q, P)) % P % Q
    print(f"  z      {z}")
    print(f"  r      {r:040x}")
    print(f"  s      {s:040x}")
    print(f"  verify computes v = {virt:040x}")
    print("  ...which is r. u1 still exists, but g^u1 == 1, so the hash")
    print("  contributes nothing. Only r and s were ever used to build it.")

    print()
    print("[5] the control: same signature, honest g")
    check(
        "the magic signature fails under the honest generator",
        not verify(hh, magic, G, Y),
    )
    print("  So the signature is not a break of DSA. It is a break of a DSA")
    print("  verifier that will accept a g it should have rejected. (p+1)^u mod p")
    print("  is 1 only because p+1 is 1 mod p; the real g is not.")

    print()
    print("[6] determinism")
    r2 = pow(Y, z, P) % Q
    s2 = r2 * pow(z, -1, Q) % Q
    check("second construction gives the same integers", (r2, s2) == magic)
    print(f"  magic sha256 {hashlib.sha256(f'{r}{s}'.encode()).hexdigest()[:16]}")

    print()
    print(f"{_PASS} passed, {_FAIL} failed")
    return 0 if _FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
