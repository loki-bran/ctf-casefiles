#!/usr/bin/env python3
"""S5C34: Diffie-Hellman with a man in the middle, in both directions.

The claim under test: a MITM who never learns a or b can still end up holding
the exact key both sides use, because DH authenticates nothing. It hands back a
number that agrees with whoever is talking to it, and the number is the
attacker's choice.

Stdlib only. The transport cipher is a SHA-256 keystream XOR so the focus stays
on the exchange; the break does not care what the cipher is.
"""

import hashlib
import sys

# RFC 3526, 2048-bit MODP group ("group 14"). Real parameters, not a toy prime:
# if the attack needed a small prime it would not be a real attack.
P_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
P = int(P_HEX, 16)
G = 2

A_PRIV = 0x5EED_1234_ABCD_0001_5EED_1234_ABCD_0002  # Alice's exponent
B_PRIV = 0x0BAD_C0DE_1111_2222_0BAD_C0DE_1111_2223  # Bob's exponent (odd on purpose)
R_PRIV = 0x0FF1_CE00_D00D_1111_0FF1_CE00_D00D_2222  # the attacker's exponent

MESSAGE = b"meet me at the usual place, bring the key exchange" * 1


def keystream(secret_int, n):
    """Deterministic keystream from the shared secret. Not AES, not the point."""
    seed = hashlib.sha256(str(secret_int).encode()).digest()
    out = b""
    ctr = 0
    while len(out) < n:
        out += hashlib.sha256(seed + ctr.to_bytes(4, "big")).digest()
        ctr += 1
    return out[:n]


def enc(secret_int, msg):
    ks = keystream(secret_int, len(msg))
    return bytes(a ^ b for a, b in zip(msg, ks))


def dec(secret_int, blob):
    return enc(secret_int, blob)


def printable(blob):
    return all(32 <= c < 127 for c in blob)


def main():
    print(f"p           : {P.bit_length()} bits (RFC 3526 group 14), g = {G}")

    # --- Step 1: the honest exchange -------------------------------------
    A = pow(G, A_PRIV, P)
    B = pow(G, B_PRIV, P)
    s_alice = pow(B, A_PRIV, P)
    s_bob = pow(A, B_PRIV, P)
    print(f"honest      : A = g^a mod p, B = g^b mod p, both {A.bit_length()} bits")
    print(f"honest      : secrets match: {s_alice == s_bob}")

    blob = enc(s_alice, MESSAGE)
    print(f"honest      : Alice -> Bob, {len(blob)} bytes, Bob reads: {dec(s_bob, blob) == MESSAGE}")

    # --- Step 2: the passive attacker ------------------------------------
    # Mallory sees A and B on the wire and has neither exponent.
    guesses = [0, 1, s_alice ^ s_bob, (s_alice * s_bob) % P]
    passed = [g for g in guesses if dec(g, blob).startswith(b"meet me")]
    print(f"passive     : Mallory has A and B, no a, no b; {len(guesses)} guesses, hits: {len(passed)}")
    print(f"passive     : guess 0 decrypts as: {dec(0, blob)[:12]!r}")


    # --- Step 3: the wrong move, substituting your own DH value ----------
    # This is the attack everyone thinks of first: put your own g^r in the
    # middle instead of their public value. It does not fail, it just costs
    # more than the real one: Alice and Bob end up on *different* keys, and
    # Mallory has to decrypt and re-encrypt every message in both directions.
    Mr = pow(G, R_PRIV, P)
    s_a3 = pow(Mr, A_PRIV, P)   # Alice computes g^(r a)
    s_b3 = pow(Mr, B_PRIV, P)   # Bob computes g^(r b)
    m_a3 = pow(A, R_PRIV, P)    # Mallory computes g^(a r), same number
    m_b3 = pow(B, R_PRIV, P)
    blob3 = enc(s_a3, MESSAGE)
    relayed = enc(s_b3, dec(m_a3, blob3))
    print(f"own value   : secrets agree: {s_a3 == s_b3}")
    print(f"own value   : Mallory computes both sides' secrets: {m_a3 == s_a3} {m_b3 == s_b3} -> keys held: 2")
    print(f"own value   : so she must decrypt and re-encrypt each direction; Bob reads: {dec(s_b3, relayed) == MESSAGE}")

    # --- Step 4: MITM with a small-order element, A' = 1 -----------------
    # Mallory replaces each public value with 1 before forwarding.
    A1, B1 = 1, 1
    s_a1 = pow(B1, A_PRIV, P)   # = 1
    s_b1 = pow(A1, B_PRIV, P)   # = 1
    blob1 = enc(s_a1, MESSAGE)
    print(f"mitm a'=1   : Alice sees B'={B1}, Bob sees A'={A1}")
    print(f"mitm a'=1   : Alice's secret = {s_a1}, Bob's secret = {s_b1}, agree: {s_a1 == s_b1}")
    print(f"mitm a'=1   : Mallory recovers the message exactly: {dec(s_a1, blob1) == MESSAGE}")

    # --- Step 5: MITM with A' = p (which is 0 mod p) ---------------------
    Ap, Bp = P, P
    s_ap = pow(Bp, A_PRIV, P)   # = 0
    s_bp = pow(Ap, B_PRIV, P)   # = 0
    blob2 = enc(s_ap, MESSAGE)
    print(f"mitm a'=p   : Alice sees B'=p, Bob sees A'=p")
    print(f"mitm a'=p   : Alice's secret = {s_ap}, Bob's secret = {s_bp}, agree: {s_ap == s_bp}")
    print(f"mitm a'=p   : Mallory recovers the message exactly: {dec(s_ap, blob2) == MESSAGE}")

    # --- Step 6: control, the relay that changes nothing ------------------
    # If Mallory only forwards A and B untouched, she gets nothing. This is the
    # control for steps 3 and 4: it proves the attack is the substituted value,
    # not the act of sitting in the middle.
    blob6 = enc(s_alice, MESSAGE)
    found = [g for g in (0, 1) if dec(g, blob6).startswith(b"meet me")]
    print(f"relay only  : secrets match: {s_alice == s_bob}, Mallory's 2 guesses hit: {len(found)}")

    # --- Step 7: p-1, the element that is not 0 or 1 ----------------------
    # (p-1)^b mod p is 1 when b is even and p-1 when b is odd. Two candidates,
    # both computable without any private key. Two tries beats zero.
    Pm = P - 1
    s_a7 = pow(Pm, A_PRIV, P)   # Alice's secret when she is handed p-1
    s_b7 = pow(Pm, B_PRIV, P)   # Bob's secret when he is handed p-1
    blob4 = enc(s_a7, MESSAGE)
    cands = [1, P - 1]
    hit = [c for c in cands if dec(c, blob4).startswith(b"meet me")]
    name = lambda v: '1' if v == 1 else ('p-1' if v == P - 1 else str(v))
    print(f"mitm a'=p-1 : Alice's secret = {name(s_a7)}, Bob's secret = {name(s_b7)}, same: {s_a7 == s_b7}")
    print(f"mitm a'=p-1 : Mallory tries both of {len(cands)}: {len(hit)}/2 hit on Alice's side")
    print(f"mitm a'=p-1 : recovered from that key: {dec(hit[0], blob4)[:24]!r}")

    ok = (s_alice == s_bob and not passed and s_a1 == 1 and s_bp == 0
          and s_a3 != s_b3 and m_a3 == s_a3 and m_b3 == s_b3
          and dec(s_a1, blob1) == MESSAGE and dec(s_ap, blob2) == MESSAGE
          and len(found) == 0 and len(hit) == 1
          and s_a7 in cands and s_b7 in cands and s_a7 != s_b7)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())