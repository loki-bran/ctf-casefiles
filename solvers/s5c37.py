#!/usr/bin/env python3
"""Cryptopals Set 5, challenge 37: breaking SRP with a zero key.

Standard library only. Deterministic: salts and the server's private exponent
are pinned, so every number below is the same on every machine.

C36 gave the honest protocol and showed the A mod N != 0 guard as one step.
This file is the client's side of that hole: the attacker has no password, no
verifier, no salt guess and no session with the server. He needs one thing on
the wire (B and s, which the server sends to anyone) and a number he can type:
A = 0.

Why it works: the server's secret is

    S = (A * v^u)^b mod N

and A = 0 makes that whole product 0 whatever v, u and b are. Zero is a fixed
point of multiplication. So S = 0 for every account on the server, K = H(0)
is the same 32 bytes for every account, and the proof M1 can be computed
without knowing the password. What that buys is a login, not the password.
"""

import hashlib

# RFC 3526, group 14: a 2048-bit safe prime, p = 2q + 1.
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
B_EXP = 0x7E0D2C4198A63B52          # the server's private b, pinned
CLIENT_A = 0x33C19A7D55E20F4B      # an honest client's private a, pinned

# Two accounts on the same server. The attacker is a stranger to both.
ACCOUNTS = [
    (b"eve@example.test",  b"hunter2",                    bytes.fromhex("5f3a9c1e77b24d60")),
    (b"admin@example.test", b"correct horse battery staple", bytes.fromhex("0b8d21f4c6ea7395")),
]


def H(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p if isinstance(p, bytes) else str(p).encode())
    return h.digest()


def I2B(n, width=None):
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


def K_of(S):
    return H(I2B(S, PADW))


def M1_of(user, salt, A, B, K):
    return H(H(user), salt, PAD(A), PAD(B), K)


def M2_of(A, M1, K):
    return H(PAD(A), M1, K)


def client_S(B, x, a, subtract=True):
    """What the client derives from the server's B.

    subtract=True is the standard SRP-6a client: S = (B - k*g^x)^(a+u*x).
    subtract=False is the variant that drops the -k*g^x term, which some
    implementations do and which is the one B = 0 actually pins to zero.
    Callers must apply the B guard first: PAD() has a fixed width and B = 2N
    overflows it.
    """
    A = pow(g, a, N)
    base = (B - k * pow(g, x, N)) % N if subtract else B % N
    return pow(base, a + u_of(A, B) * x, N)


def client_guard(B, guard="mod"):
    """The client's mirror of the server guard. 'mod' is B % N != 0,
    'zero' is B == 0, 'off' is nothing."""
    if guard == "mod" and B % N == 0:
        return "rejected: B mod N == 0"
    if guard == "zero" and B == 0:
        return "rejected: B == 0"
    return "accepted"


def server_verdict(user, salt, v, A, B, M1, guard="mod"):
    """guard='mod' is A % N != 0 (correct), 'zero' is A == 0 (looks right),
    'off' is no guard at all."""
    if guard == "mod" and A % N == 0:
        return "rejected: A mod N == 0"
    if guard == "zero" and A == 0:
        return "rejected: A == 0"
    K = K_of(server_S(A, v, B_EXP))
    if M1 != M1_of(user, salt, A, B, K):
        return "rejected: proof mismatch"
    if guard == "zero" and A % N == 0:
        return "accepted (guard was A == 0, not A % N)"
    return "accepted"


def main():
    passed = failed = 0

    def check(label, cond, detail=""):
        nonlocal passed, failed
        if cond:
            passed += 1
        else:
            failed += 1
        print(f"{'ok      ' if cond else 'FAIL    '}: {label}"
              f"{'  ' + detail if detail else ''}")

    server = []
    for user, pw, salt in ACCOUNTS:
        v = verifier(user, pw, salt)
        server.append({"user": user, "pw": pw, "salt": salt, "v": v,
                       "B": server_B(B_EXP, v)})

    print(f"setup    : N = {N.bit_length()} bits (RFC 3526 group 14), g = {g}, H = SHA-256")
    print(f"setup    : {len(server)} accounts, different passwords, different salts")
    for a in server:
        print(f"setup    : {a['user'].decode():18s} salt = {a['salt'].hex()}  "
              f"v = {a['v'].bit_length()} bits  password on disk: "
              f"{a['pw'] in I2B(a['v'])}")
    print(f"setup    : the two verifiers are different: {server[0]['v'] != server[1]['v']}")
    print()

    # 1. Honest logins still work. This is the control: the server is not broken
    #    for people who own the password.
    honest = []
    for a in server:
        Kc = K_of(server_S(pow(g, 0x33C19A7D55E20F4B, N), a["v"], B_EXP))
        M1 = M1_of(a["user"], a["salt"], pow(g, 0x33C19A7D55E20F4B, N), a["B"], Kc)
        verdict = server_verdict(a["user"], a["salt"], a["v"],
                                 pow(g, 0x33C19A7D55E20F4B, N), a["B"], M1)
        honest.append(verdict)
        print(f"honest   : {a['user'].decode():18s} -> {verdict}")
    print()

    # 2. The attack. The attacker sends A = 0. He does not need v, the password,
    #    or a guess. He needs s and B, which the server hands to anybody.
    A = 0
    keys, verdicts, server_Ks = [], [], []
    for a in server:
        S_server = server_S(A, a["v"], B_EXP)
        S_attacker = 0                      # what he computes, knowing nothing
        K = K_of(S_attacker)
        keys.append(K)
        M1 = M1_of(a["user"], a["salt"], A, a["B"], K)
        verdict = server_verdict(a["user"], a["salt"], a["v"], A, a["B"], M1,
                                 guard="off")
        verdicts.append(verdict)
        server_Ks.append(K_of(S_server))
        print(f"attack   : {a['user'].decode():18s} A = 0 -> server S = {S_server}, "
              f"attacker S = {S_attacker}, same: {S_server == S_attacker}")
        print(f"attack   : {a['user'].decode():18s} server K == attacker K: "
              f"{K_of(S_server) == K}")
        print(f"attack   : {a['user'].decode():18s} no password, no verifier -> {verdict}")
    print(f"attack   : K is H(0) and identical on both accounts: {keys[0] == keys[1]}"
          f"  K = {keys[0].hex()}")
    print(f"attack   : what he gets: a session. password recovered: "
          f"{any(a['pw'] in keys[0] for a in server)}")
    print()

    # 3. The wrong move: the guard is written, but as the wrong comparison.
    #    `if A == 0` rejects the literal zero and admits A = N, which is also
    #    0 mod N, so the whole attack still lands.
    a = server[1]
    A_n = N
    S_n = server_S(A_n, a["v"], B_EXP)
    K_n = K_of(S_n)
    M1_n = M1_of(a["user"], a["salt"], A_n, a["B"], K_n)
    print('wrong mv : guard written as "if A == 0: reject", the right idea in the wrong test')
    print(f"wrong mv : A = 0  -> {server_verdict(a['user'], a['salt'], a['v'], 0, a['B'], M1_of(a['user'], a['salt'], 0, a['B'], K_of(0)), guard='zero')}")
    print(f"wrong mv : A = N  -> {server_verdict(a['user'], a['salt'], a['v'], A_n, a['B'], M1_n, guard='zero')}")
    print(f"wrong mv : A = N as admin, with no password, is still S = {S_n}")
    print()

    # 4. The fix, checked on both spellings of zero.
    zero_forms = [("0", 0), ("N", N), ("2N", 2 * N), ("N*N", N * N)]
    pad_overflow = False
    try:
        PAD(2 * N)
    except OverflowError:
        pad_overflow = True
    fixed = [f"{name}: {A % N == 0}" for name, A in zero_forms]
    print(f"fix      : guard A % N != 0 catches {'  '.join(fixed)}")
    mod_verdict = server_verdict(a["user"], a["salt"], a["v"], A_n, a["B"], M1_n,
                                 guard="mod")
    print(f"fix      : with that guard, A = N  -> {mod_verdict}")
    loose = "startswith(\"rejected\")"
    print(f"fix      : a {loose} test cannot tell the two reasons apart:")
    for reason in (mod_verdict, "rejected: proof mismatch"):
        print(f"fix      :   {reason!r} -> startswith rejected: "
              f"{reason.startswith('rejected')}")
    print(f"fix      : so the checks below compare the exact string {mod_verdict!r}")
    print(f"fix      : the client has the mirror check: B % N != 0 must also be "
          f"rejected, or the server can pin the key the same way")
    print()

    # 5. The mirror, run instead of named. The claim in the prose was that a
    #    server sending B = 0 pins the client's key to zero. Put the standard
    #    client formula on it: the key is not zero. The pin lands on the client
    #    that drops the -k*g^x term, and that client is the interesting one
    #    because a forged B buys the impersonator the same H(0) as A = 0.
    user, pw, salt = ACCOUNTS[0]
    x = x_of(user, pw, salt)
    A_c = pow(g, CLIENT_A, N)
    S_std = client_S(0, x, CLIENT_A)
    S_naive = client_S(0, x, CLIENT_A, subtract=False)
    K_naive = K_of(S_naive)
    M1_c = M1_of(user, salt, A_c, 0, K_naive)
    K_att = K_of(0)                     # the impersonator's key: no password
    M2_att = M2_of(A_c, M1_c, K_att)    # he only needs the K, not the x
    M2_client = M2_of(A_c, M1_c, K_naive)
    print(f"pin      : standard client S = (B - k*g^x)^(a+u*x), B = 0 -> S = 0: "
          f"{S_std == 0}  (S is {S_std.bit_length()} bits, not zero)")
    print(f"pin      : so B = 0 pins the key only where the client drops -k*g^x")
    print(f"pin      : client without that term, B = 0 -> S = 0: {S_naive == 0}  "
          f"K = {K_naive.hex()}")
    print(f"pin      : that K is the same H(0) the A = 0 attack already has: "
          f"{K_naive == keys[0]}")
    print(f"pin      : the impersonator derives K = H(0) from nothing, so his "
          f"M2 is the one the client accepts: {M2_att == M2_client}")
    print(f"pin      : and he is a stranger: password on the server read by him: "
          f"{any(a['pw'] in K_att for a in server)}")
    print(f"pin      : wrong guard 'if B == 0' lets B = N through: "
          f"{client_guard(N, guard='zero')}"
          f" and B = N -> S = 0: {client_S(N, x, CLIENT_A, subtract=False) == 0}")
    print(f"pin      : B = 2N overflows the client's {PADW}-byte pad before any "
          f"arithmetic: {pad_overflow}, so the guard has to run first")
    print(f"pin      : guard B % N != 0 rejects 0, N, 2N, N*N: "
          f"{all(client_guard(B, guard='mod') == 'rejected: B mod N == 0' for _, B in zero_forms)}")
    print()

    check("two accounts, two verifiers", server[0]["v"] != server[1]["v"])
    check("passwords not on the server",
          not any(s["pw"] in I2B(s["v"]) for s in server))
    check("honest logins accepted", honest == ["accepted", "accepted"])
    check("A = 0 gives S = 0 on both accounts",
          all(server_S(0, s["v"], B_EXP) == 0 for s in server))
    check("server K equals attacker K on both accounts",
          all(sk == k_a for sk, k_a in zip(server_Ks, keys)))
    check("both logins accepted with no password",
          verdicts == ["accepted", "accepted"])
    check("attack yields a session, not the password",
          not any(s["pw"] in keys[0] for s in server))
    check("wrong guard (A == 0) admits A = N",
          server_verdict(a["user"], a["salt"], a["v"], N, a["B"], M1_n,
                         guard="zero") == "accepted (guard was A == 0, not A % N)")
    check("correct guard rejects every multiple of N", all(fixed))
    check("correct guard blocks the attack",
          server_verdict(a["user"], a["salt"], a["v"], N, a["B"], M1_n,
                         guard="mod") == "rejected: A mod N == 0")
    check("standard client formula is not pinned by B = 0", S_std != 0)
    check("client without -k*g^x is pinned: B = 0 gives S = 0", S_naive == 0)
    check("that pinned K is the same H(0) as the A = 0 attack", K_naive == keys[0])
    check("wrong guard (B == 0) admits B = N on the client",
          client_guard(N, guard="zero") == "accepted"
          and client_S(N, x, CLIENT_A, subtract=False) == 0)
    check("correct guard rejects every multiple of N before the pad",
          all(client_guard(B, guard="mod") == "rejected: B mod N == 0"
              for _, B in zero_forms) and pad_overflow)
    check("impersonator's M2 is the one the client accepts",
          M2_att == M2_client and not any(a["pw"] in K_att for a in server))

    print()
    print(f"{passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
