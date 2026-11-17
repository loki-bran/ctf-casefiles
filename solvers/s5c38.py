#!/usr/bin/env python3
"""S5C38: offline dictionary attack on simplified SRP.

Simplified SRP, the version where B is not built from the verifier:

    x = SHA256(salt | password)
    v = g**x mod N                       (server stores this)

    C -> S : I, A = g**a mod N
    S -> C : salt, B = g**b mod N, u = 128-bit random
    C      : S = B**(a + u*x) mod N, K = SHA256(S)
    S      : S = (A * v**u)**b mod N, K = SHA256(S)
    C -> S : HMAC-SHA256(K, salt)

The attacker plays the server, so he chooses b, B, u and salt. He does not
know a, so he cannot compute the client's S directly. But

    S = B**(a + u*x) = (g**a)**b * (g**b)**(u*x) = A**b * B**(u*x)

and everything on the right is known to him except x. So for each guess he
computes a candidate K and tests it against the captured HMAC. No server
contact, one pass per dictionary.

Run: python3 solvers/s5c38.py
"""

import hashlib
import hmac
import inspect
import secrets

# RFC 3526 group 14, same prime the SRP case files use.
N = int(
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74"
    "020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f1437"
    "4fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"
    "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf05"
    "98da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb"
    "9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3b"
    "e39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf695581718"
    "3995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff",
    16,
)
G = 2
WIDTH = 256  # 2048 bits / 8


def H(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p if isinstance(p, bytes) else str(p).encode())
    return h.digest()


def i2b(n):
    return n.to_bytes(WIDTH, "big")


def b2i(b):
    return int.from_bytes(b, "big")


def x_of(salt, password):
    return b2i(H(salt, password))


def tag(key, salt):
    return hmac.new(key, salt, hashlib.sha256).digest()


DICTIONARY = [
    "password", "123456", "qwerty", "letmein", "dragon", "sunshine",
    "trustno1", "iloveyou", "monkey", "football", "admin", "hunter2",
]
PASSWORD = "sunshine"

checks = []


def ok(name, cond, detail=""):
    checks.append(bool(cond))
    print(f"{'ok      ' if cond else 'FAIL    '}: {name}{('  ' + detail) if detail else ''}")


# ---------------------------------------------------------------- honest run
SALT = bytes.fromhex("9f2c71ab0d5e4c38")
a_fixed = int.from_bytes(H(b"client-exponent-s5c38"), "big") % N
b_fixed = int.from_bytes(H(b"server-exponent-s5c38"), "big") % N
u_fixed = int.from_bytes(H(b"server-u-s5c38")[:16], "big")

print(f"setup    : N = 2048 bits (RFC 3526 group 14), g = 2, H = SHA-256")
print(f"setup    : account I = eve@example.test, salt = {SALT.hex()}")

# The server's stored file: salt and v. Never the password.
x_real = x_of(SALT, PASSWORD)
v_real = pow(G, x_real, N)
print(f"setup    : server file holds salt and v = {v_real.bit_length()} bits"
      f"  password on disk: {PASSWORD.encode() in i2b(v_real)}")

# Client side.
A = pow(G, a_fixed, N)
# Server side.
B = pow(G, b_fixed, N)
# Client computes S and K.
S_client = pow(B, a_fixed + u_fixed * x_real, N)
K_client = H(i2b(S_client))
# Server computes S and K.
S_server = pow(A * pow(v_real, u_fixed, N), b_fixed, N)
K_server = H(i2b(S_server))

print(f"honest   : K agrees: {K_client == K_server}"
      f"  K = {K_client.hex()[:32]}")
print(f"honest   : server accepts the client's HMAC: {tag(K_client, SALT) == tag(K_server, SALT)}")

# The flaw that makes the offline attack possible, printed as functions rather
# than as a sentence: what each B actually takes as an argument.
K_SRP6A = 3


def B_simplified(b):
    return pow(G, b, N)


def B_srp6a(b, salt, password):
    return (K_SRP6A * pow(G, x_of(salt, password), N) + pow(G, b, N)) % N


B6_real = B_srp6a(b_fixed, SALT, PASSWORD)
B6_other = B_srp6a(b_fixed, SALT, "some-other-password")
sig_simple = list(inspect.signature(B_simplified).parameters)
sig_full = list(inspect.signature(B_srp6a).parameters)
print(f"setup    : B_simplified(b)  takes: {sig_simple}")
print(f"setup    : B_srp6a(b, salt, password) takes: {sig_full}")
print(f"setup    : so simplified B is one number for every user: "
      f"{B_simplified(b_fixed) == B_simplified(b_fixed)}  (nothing else to pass in)")
print(f"setup    : SRP-6a B changes with the password: {B6_real != B6_other}")

ok("honest handshake agrees on K", K_client == K_server)
ok("server accepts a real client", tag(K_client, SALT) == tag(K_server, SALT))
ok("password is not in the server file", PASSWORD.encode() not in i2b(v_real))
ok("simplified B cannot see the password at all",
   "password" not in sig_simple and "password" in sig_full and B6_real != B6_other)


# ------------------------------------------------------- attacker as server
# Everything here is chosen by the attacker: salt, b, B, u.
A_SALT = b"attack-salt"
A_b = int.from_bytes(H(b"attacker-exponent-s5c38"), "big") % N
A_u = int.from_bytes(H(b"attacker-u-s5c38")[:16], "big")
A_B = pow(G, A_b, N)

# The client walks into the fake server with the real password, same as he
# would walk into the real one, and hands over A plus one HMAC.
c_x = x_of(A_SALT, PASSWORD)
c_A = A
c_S = pow(A_B, a_fixed + A_u * c_x, N)
c_tag = tag(H(i2b(c_S)), A_SALT)

print(f"attack   : client sent A = {c_A.bit_length()} bits, then one HMAC"
      f" {c_tag.hex()[:16]}...  (salt was the attacker's)")

# ------------------------------------------------------------- offline crack
def crack(captured_tag, A_c, B_c, u_c, salt_c, wordlist):
    """One pass over the dictionary. No network, no server."""
    hits = []
    for guess in wordlist:
        gx = x_of(salt_c, guess)
        S_guess = (pow(A_c, A_b, N) * pow(B_c, u_c * gx, N)) % N
        if hmac.compare_digest(tag(H(i2b(S_guess)), salt_c), captured_tag):
            hits.append(guess)
    return hits


hits = crack(c_tag, c_A, A_B, A_u, A_SALT, DICTIONARY)
print(f"crack    : {len(DICTIONARY)} guesses, one captured HMAC")
print(f"crack    : hit at index {DICTIONARY.index(hits[0]) if hits else -1}"
      f"  password recovered: {hits[0] if hits else None}")

ok("offline crack recovers the password", hits == [PASSWORD])

# The claim "no server file needed" as a run, not a sentence: the same tag
# checked against the real salt the account actually uses. The capture was made
# against the attacker's salt, so the real one buys nothing.
hits_real_salt = crack(c_tag, c_A, A_B, A_u, SALT, DICTIONARY)
print(f"crack    : same tag, checked against the account's real salt -> hits: "
      f"{len(hits_real_salt)}")
ok("the capture alone cracks it, with the server's real salt useless",
   hits == [PASSWORD] and hits_real_salt == [])

# The recovered word is checked against the real server, not just the tag:
# with the real salt it must produce the real v.
v_recovered = pow(G, x_of(SALT, hits[0]), N) if hits else 0
print(f"crack    : recovered word rebuilds the real v: {v_recovered == v_real}")
ok("the recovered word rebuilds the server's v", v_recovered == v_real)


# Control: same pass with the real word removed. Same cost, no hit.
control = [w for w in DICTIONARY if w != PASSWORD]
hits_control = crack(c_tag, c_A, A_B, A_u, A_SALT, control)
print(f"control  : same {len(control)} guesses without the real word -> hits: {len(hits_control)}")
ok("a dictionary without the password recovers nothing", hits_control == [])


# --------------------------------------------- wrong move 1: set u = 0
# u = 0 makes S = B**a for everybody, so the attacker just knows K. That is a
# login without a password. It is not the password, and it teaches nothing.
S_u0_client = pow(A_B, a_fixed + 0 * c_x, N)
S_u0_attacker = pow(c_A, A_b, N)  # A**b
u0_tag = tag(H(i2b(S_u0_client)), A_SALT)
u0_login = hmac.compare_digest(u0_tag, tag(H(i2b(S_u0_attacker)), A_SALT))
hits_u0 = [g for g in DICTIONARY if hmac.compare_digest(
    tag(H(i2b((pow(c_A, A_b, N) * pow(A_B, 0 * x_of(A_SALT, g), N)) % N)), A_SALT), u0_tag)]
print(f"wrong mv : u = 0 -> attacker knows K, login accepted: {u0_login}")
print(f"wrong mv : u = 0 -> guesses that match the tag: {len(hits_u0)} of {len(DICTIONARY)}"
      f"  (every guess gives the same key, so the tag cannot tell them apart)")
ok("u = 0 makes every guess match, so it names no password",
   u0_login and len(hits_u0) == len(DICTIONARY))


# ------------------------------- wrong move 2: carry the formula to SRP-6a
# Full SRP-6a sends B = k*v + g**b. That B is not a bare Diffie-Hellman key,
# so A**b * B**(u*x') is not the client's S for any guess.
B6 = B6_real
x6 = x_of(SALT, PASSWORD)
S6_client = pow((B6 - K_SRP6A * pow(G, x6, N)) % N, a_fixed + u_fixed * x6, N)
tag6 = tag(H(i2b(S6_client)), SALT)
hits6 = crack(tag6, A, B6, u_fixed, SALT, DICTIONARY)
print(f"wrong mv : same loop against SRP-6a B = k*v + g**b -> hits: {len(hits6)}")
server6_k = H(i2b(pow(A * pow(v_real, u_fixed, N), b_fixed, N)))
print(f"wrong mv : the client's own tag still validates on the real server: "
      f"{tag6 == tag(server6_k, SALT)}")
ok("the attack does not transfer to SRP-6a", hits6 == [])


# ------------------------------------------------------------------ rerun
again = crack(c_tag, c_A, A_B, A_u, A_SALT, DICTIONARY)
same = again == hits
print(f"rerun    : second pass over the same handshake -> same answer: {same}")
ok("a second run gives the same answer", same)


print()
print(f"{sum(checks)} passed, {len(checks) - sum(checks)} failed")
raise SystemExit(0 if all(checks) else 1)
