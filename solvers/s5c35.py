#!/usr/bin/env python3
"""S5C35: Diffie-Hellman with negotiated groups, broken by a malicious generator.

The claim under test: the *parameters* of the group travel over the same
unsigned wire as the public values. Whoever supplies p and g supplies the
shared secret. Pick g with a tiny order and both sides land on a number drawn
from a set of size 1 or 2, computable with no exponent and no discrete log.

The model, stated so it can be argued with: Alice and Bob both receive (p, g)
from the wire before they compute anything. That is what "negotiated groups"
means, and it is the assumption the whole break rests on. Step 3 shows what
happens when the assumption is only half true.

Stdlib only. Transport cipher is a SHA-256 keystream XOR, same as S5C34: the
break does not care what the cipher is.
"""

import hashlib
import sys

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
A_PRIV = 0x5EED_1234_ABCD_0001_5EED_1234_ABCD_0002
B_PRIV = 0x0BAD_C0DE_1111_2222_0BAD_C0DE_1111_2222
MESSAGE = b"meet me at the usual place, bring the key exchange"


def keystream(secret_int, n):
    seed = hashlib.sha256(str(secret_int).encode()).digest()
    out = b""
    ctr = 0
    while len(out) < n:
        out += hashlib.sha256(seed + ctr.to_bytes(4, "big")).digest()
        ctr += 1
    return out[:n]


def enc(secret_int, msg):
    return bytes(a ^ b for a, b in zip(msg, keystream(secret_int, len(msg))))


def dec(secret_int, blob):
    return enc(secret_int, blob)


def handshake(p, g_a, g_b, a=A_PRIV, b=B_PRIV):
    """Alice is told (p, g_a), Bob is told (p, g_b). Returns (Ka, Kb, A, B)."""
    A = pow(g_a, a, p)
    B = pow(g_b, b, p)
    return pow(B, a, p), pow(A, b, p), A, B


def main():
    print(f"p           : {P.bit_length()} bits (RFC 3526 group 14), negotiated g = {G}")

    # --- Step 1: honest, both sides told the same real group ---------------
    ka, kb, A, B = handshake(P, G, G)
    print(f"honest      : A = g^a mod p, B = g^b mod p, both {A.bit_length()} bits")
    print(f"honest      : secrets match: {ka == kb}")
    blob = enc(ka, MESSAGE)
    print(f"honest      : Alice -> Bob, {len(blob)} bytes, Bob reads: {dec(kb, blob) == MESSAGE}")

    # --- Step 2: the eavesdropper who only listens ------------------------
    guesses = [0, 1, ka ^ kb, (ka * kb) % P]
    hits = [g for g in guesses if dec(g, blob).startswith(b"meet me")]
    print(f"passive     : attacker sees A, B, p, g; 4 guesses, hits: {len(hits)}")

    # --- Step 3: THE WRONG MOVE, inject on one side only -------------------
    # This is the version that looks like it worked, and it does not. Rewrite
    # the group for Alice alone. Alice's own public value becomes 1^a = 1 and
    # she sends that to Bob, so Bob's secret is 1^b = 1: the attacker's number.
    # But Alice's secret is B^a with B = 2^b, a 2047-bit number the attacker
    # cannot compute. So the attacker ends up holding Bob's half of the session
    # and losing Alice's, and Alice's ciphertext is readable by nobody. Print
    # both sides instead of assuming the injection worked.
    ka1, kb1, A1, B1 = handshake(P, 1, G)
    print(f"one-sided   : Alice told g'=1, Bob told g=2, Alice's public value A' = {A1}")
    print(f"one-sided   : Alice's secret is {ka1.bit_length()} bits, Bob's secret = {kb1}, agree: {ka1 == kb1}")
    blob1 = enc(ka1, MESSAGE)
    print(f"one-sided   : attacker holds 1, Bob reads: {dec(kb1, blob1) == MESSAGE}")
    # What the attacker did get: Bob's own sends are keyed with the 1 he chose.
    # Half a proxy, and a dead session: Alice's traffic is now unreadable to
    # both Bob and the attacker, which is how the break gets noticed.
    print(f"one-sided   : Bob's own sends readable with the attacker's 1: {dec(1, enc(kb1, MESSAGE)) == MESSAGE}")

    # --- Step 4: g'=1 for both sides --------------------------------------
    ka2, kb2, _, _ = handshake(P, 1, 1)
    blob2 = enc(ka2, MESSAGE)
    print(f"mitm g'=1   : Alice's secret = {ka2}, Bob's secret = {kb2}, agree: {ka2 == kb2}")
    print(f"mitm g'=1   : attacker computes 1^anything = 1, reads: {dec(1, blob2) == MESSAGE}")

    # --- Step 5: g'=p, which is 0 modulo p ---------------------------------
    ka3, kb3, _, _ = handshake(P, P, P)
    blob3 = enc(ka3, MESSAGE)
    print(f"mitm g'=p   : Alice's secret = {ka3}, Bob's secret = {kb3}, agree: {ka3 == kb3}")
    print(f"mitm g'=p   : attacker computes p^anything = 0, reads: {dec(0, blob3) == MESSAGE}")

    # --- Step 6: g'=p-1, the one that is neither 0 nor 1 -------------------
    # (p-1)^x mod p is 1 for even x and p-1 for odd x. Both sides get the same
    # number because (p-1)^(ab) is the same expression on both sides. Two
    # candidates, no exponent needed, one of them is right.
    pm_hits = []
    for label, a, b in (("ab even", A_PRIV, B_PRIV), ("ab odd ", A_PRIV ^ 1, B_PRIV ^ 1)):
        ka4, kb4, A4, B4 = handshake(P, P - 1, P - 1, a=a, b=b)
        blob4 = enc(ka4, MESSAGE)
        cands = [c for c in (1, P - 1) if dec(c, blob4).startswith(b"meet me")]
        pm_hits.append(len(cands))
        print(f"mitm g'=p-1 : {label}, public values in {{1, p-1}}: {A4 in (1, P-1)} {B4 in (1, P-1)}, "
              f"agrees: {ka4 == kb4}, secret is {'1' if ka4 == 1 else 'p-1'}, "
              f"attacker tries 1 and p-1, hits: {len(cands)}/2")

    # --- Step 7: control, relay the honest parameters untouched -----------
    found = [g for g in (0, 1) if dec(g, blob).startswith(b"meet me")]
    print(f"relay only  : params untouched, attacker's 2 guesses hit: {len(found)}")

    # --- Step 8: the fix that costs one line ------------------------------
    # Validate what arrives: g must be a real generator candidate, not the
    # small-order set. This is the check that turns step 4-6 back into step 2.
    def acceptable_g(value, p):
        return 2 <= value <= p - 2

    print(f"validate g  : g=2 accepted: {acceptable_g(2, P)}, g=1: {acceptable_g(1, P)}, "
          f"g=p: {acceptable_g(P, P)}, g=p-1: {acceptable_g(P - 1, P)}")

    ok = (ka == kb and len(hits) == 0 and ka1 != kb1 and kb1 == 1
          and dec(kb1, blob1) != MESSAGE  # wrong move does not even deliver
          and dec(1, enc(kb1, MESSAGE)) == MESSAGE  # but it does buy Bob's half
          and ka2 == kb2 == 1 and dec(1, blob2) == MESSAGE
          and ka3 == kb3 == 0 and dec(0, blob3) == MESSAGE
          and pm_hits == [1, 1]
          and len(found) == 0
          and acceptable_g(2, P) and not acceptable_g(1, P)
          and not acceptable_g(P, P) and not acceptable_g(P - 1, P))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())