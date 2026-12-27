#!/usr/bin/env python3
"""Cryptopals Set 5, challenge 36: Secure Remote Password (SRP-6a), plus the
guard a naive implementation leaves out.

Standard library only. Deterministic: the salt and both private exponents are
pinned, so this prints the same numbers on every machine. Everything it claims,
it prints.

The protocol (SRP-6a, as in RFC 5054):

    server stores   s (salt) and v = g^x mod N,  x = H(s | H(I ":" P))
    client -> server   I, A = g^a mod N
    server -> client   s, B = k*v + g^b mod N     k = H(N | PAD(g))
    both compute u = H(PAD(A) | PAD(B))
        server  S = (A * v^u)^b mod N
        client  S = (B - k*g^x)^(a + u*x) mod N
    both derive K = H(S) and prove they hold it with M1.

The password never crosses the wire, and the server never stores it.
"""

import hashlib

# RFC 3526, group 14: a 2048-bit safe prime, p = 2q + 1 with q prime.
N_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
N = int(N_HEX, 16)
g = 2
PADW = (N.bit_length() + 7) // 8

PW = b"correct horse battery staple"
USER = b"loki@example.test"
SALT = bytes.fromhex("5f3a9c1e77b24d60")
A_EXP = 0x33C19A7D55E20F4B                # the client's private a
B_EXP = 0x7E0D2C4198A63B52                # the server's private b

CANDIDATES = [
    b"password", b"hunter2", b"letmein", b"correct horse battery stabl",
    b"correct horse battery staple ", b"Correct horse battery staple", PW,
]


def H(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p if isinstance(p, bytes) else str(p).encode())
    return h.digest()


def I2B(n, width=None):
    """Big-endian bytes of n, zero padded to width if given."""
    return n.to_bytes(width if width else (n.bit_length() + 7) // 8, "big")


def PAD(n):
    return I2B(n, PADW)


def Hn(*parts):
    return int.from_bytes(H(*parts), "big")


k = Hn(PAD(N), PAD(g))


def x_of(user, pw, salt):
    return Hn(salt, H(user, b":", pw))


def verifier(user, pw, salt):
    return pow(g, x_of(user, pw, salt), N)


def server_B(b, v):
    return (k * v + pow(g, b, N)) % N


def u_of(A, B):
    return Hn(PAD(A), PAD(B))


def server_S(A, v, b):
    return pow((A * pow(v, u_of(A, server_B(b, v)), N)) % N, b, N)


def client_S(B, a, pw, salt):
    x = x_of(USER, pw, salt)
    u = u_of(pow(g, a, N), B)
    return pow((B - k * pow(g, x, N)) % N, a + u * x, N)


def K_of(S):
    return H(I2B(S, PADW))


def M1_of(A, B, K):
    return H(H(USER), SALT, PAD(A), PAD(B), K)


def server_verdict(A, B, M1, v, guard_A=True):
    """What the server does with a client's A and proof M1."""
    if guard_A and A % N == 0:
        return "rejected: A mod N == 0"
    K = K_of(server_S(A, v, abs(B_EXP)))
    return "accepted" if M1 == M1_of(A, B, K) else "rejected: proof mismatch"


def main():
    passed = failed = 0

    def check(label, cond, detail=""):
        nonlocal passed, failed
        if cond:
            passed += 1
        else:
            failed += 1
        print(f"{'ok      ' if cond else 'FAIL    '}: {label}{'  ' + detail if detail else ''}")

    v_true = verifier(USER, PW, SALT)
    A = pow(g, A_EXP, N)
    B = server_B(abs(B_EXP), v_true)

    print(f"setup    : N = {N.bit_length()} bits (RFC 3526 group 14), g = {g}, "
          f"H = SHA-256, k = H(N|PAD(g))")
    print(f"setup    : server stores I = {USER.decode()}, salt = {SALT.hex()}, "
          f"v = g^x mod N ({v_true.bit_length()} bits)")
    print(f"setup    : password stored on the server: {PW in I2B(v_true)}")
    print()

    # 1. Honest handshake.
    Kc = K_of(client_S(B, A_EXP, PW, SALT))
    M1 = M1_of(A, B, Kc)
    print(f"honest   : Alice sends A = g^a mod N ({A.bit_length()} bits)")
    print(f"honest   : server sends B = k*v + g^b mod N ({B.bit_length()} bits)")
    print(f"honest   : client K == server K: "
          f"{Kc == K_of(server_S(A, v_true, abs(B_EXP)))}")
    print(f"honest   : session key K = {Kc.hex()}")
    print(f"honest   : Alice's proof M1 = {M1.hex()}")
    print(f"honest   : server says: {server_verdict(A, B, M1, v_true)}")
    print()

    # 2. One character off in the password.
    Kc_wrong = K_of(client_S(B, A_EXP, b"correct horse battery stapl", SALT))
    print(f"wrong pw : Alice recomputes K with one letter missing: "
          f"same key as before: {Kc_wrong == Kc}")
    print(f"wrong pw : server says: "
          f"{server_verdict(A, B, M1_of(A, B, Kc_wrong), v_true)}")
    print()

    # 3. What actually travelled on the wire.
    wire = [USER, SALT, PAD(A), PAD(B)]
    print(f"wire     : {len(wire)} values, {sum(map(len, wire))} bytes; "
          f"password appears in it: {any(PW in w for w in wire)}")
    print(f"wire     : salt is sent in the clear (it is a salt, not a secret), "
          f"and is useless without the password")
    print()

    # 4. A guess can only be tested by talking to the server: one per handshake.
    #    Nothing in A, B or s lets you close out a guess on your own, because the
    #    check needs a the attacker does not have, so he has to send a proof and
    #    be told no. That is rate-limiting's whole job here.
    attempts = 0
    for cand in CANDIDATES:
        attempts += 1
        Kc_try = K_of(client_S(B, A_EXP, cand, SALT))
        if server_verdict(A, B, M1_of(A, B, Kc_try), v_true) == "accepted":
            break
    print(f"wire att.: offline test from A, B, s alone: needs b, so it is a "
          f"discrete log, not a comparison (measured two lines down)")
    print(f"wire att.: posing as a client instead, {len(CANDIDATES)} guesses take "
          f"{attempts} handshakes, accepted on attempt #{attempts}")

    # 4b. That reason, turned into a measurement. An offline test has to recover
    #     the server's exponent b from B = k*v + g^b, because the comparison sits
    #     on the server side of it. In a group small enough to take a discrete
    #     log in, the loop below recovers b and closes out a guess with zero
    #     handshakes. On the group at the top of this file the identical loop is
    #     out of reach. Both printed, so the claim is a count and not my word.
    p_t, g_t, k_t, u_t = 23, 5, 3, 3
    x_t, a_t, b_t = 4, 6, 9
    dict_t = list(range(1, 8))                  # the guesses, as exponents
    v_t = pow(g_t, x_t, p_t)
    A_t = pow(g_t, a_t, p_t)
    B_t = (k_t * v_t + pow(g_t, b_t, p_t)) % p_t
    inv_k = pow(k_t, -1, p_t)
    S_server_t = pow(A_t * pow(v_t, u_t, p_t), b_t, p_t)
    fits = []
    tried = 0
    for b_guess in range(1, p_t):
        tried += 1
        cand = (B_t - pow(g_t, b_guess, p_t)) % p_t * inv_k % p_t
        for x_guess in dict_t:
            if pow(g_t, x_guess, p_t) == cand:
                fits.append((x_guess, b_guess))
    # Every pair above is consistent with the public values. The session key is
    # the second test, and in a group this small the first test alone is not
    # enough: more than one (guess, exponent) pair fits the same transcript.
    S_hits = [(x, b) for (x, b) in fits
              if pow(A_t * pow(pow(g_t, x, p_t), u_t, p_t), b, p_t) == S_server_t]
    print(f"wire offl.: toy group p={p_t}, {len(dict_t)} guesses, {tried} exponents "
          f"tried -> {len(fits)} (guess, b) pair(s) fit the transcript, "
          f"{len(S_hits)} survive the session-key test "
          f"{S_hits} (true pair {(x_t, b_t)}), handshakes: 0")
    print(f"wire offl.: the same loop on the group above: b is "
          f"{abs(B_EXP).bit_length()} bits in this run (256 if random), so "
          f"{pow(2, abs(B_EXP).bit_length())} exponents to try")
    print()

    # 5. Steal the verifier file and the dictionary runs offline.
    idx = None
    for i, cand in enumerate(CANDIDATES, 1):
        if verifier(USER, cand, SALT) == v_true:
            idx = i
    print(f"verifier : stolen s and v, {len(CANDIDATES)} candidates -> "
          f"hit on guess #{idx} ({CANDIDATES[idx-1].decode()!r})")
    print()
    print(f"           That is the limit worth saying out loud: SRP protects "
          f"the wire, not the server's disk.")
    print()

    # 6. The wrong move: the server drops the A guard.
    A0 = 0
    S0 = server_S(A0, v_true, abs(B_EXP))
    K0 = K_of(S0)
    print(f"wrong mv : attacker sends A = 0 and the proof for K = H(0): "
          f"K = {K0.hex()[:16]}..")
    print(f"wrong mv : guard off -> {server_verdict(A0, B, M1_of(A0, B, K0), v_true, guard_A=False)}")
    print(f"wrong mv : guard on  -> {server_verdict(A0, B, M1_of(A0, B, K0), v_true, guard_A=True)}")
    print()

    check("honest handshake agrees",
          Kc == K_of(server_S(A, v_true, abs(B_EXP))))
    check("honest handshake accepted",
          server_verdict(A, B, M1, v_true) == "accepted")
    check("wrong password rejected, and for the right reason",
          server_verdict(A, B, M1_of(A, B, Kc_wrong), v_true)
          == "rejected: proof mismatch")
    check("password absent from wire", not any(PW in w for w in wire))
    check("password absent from server", PW not in I2B(v_true))
    check("each guess costs one handshake", attempts == len(CANDIDATES))
    check("offline test closes in a group with a cheap discrete log",
          S_hits == [(x_t, b_t)] and len(fits) > 1)
    check("stolen verifier falls", idx == len(CANDIDATES))
    check("guard off admits A=0",
          server_verdict(A0, B, M1_of(A0, B, K0), v_true, guard_A=False) == "accepted")
    check("guard on rejects A=0, and names the guard",
          server_verdict(A0, B, M1_of(A0, B, K0), v_true, guard_A=True)
          == "rejected: A mod N == 0")

    print()
    print(f"{passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())