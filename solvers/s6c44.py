"""S6C44 - DSA private key recovery from a real signature file.

    python3 solvers/s6c44.py

Reads data/44.txt: 11 signatures, one published public key y. Finds the
signatures that reused k, recovers k, recovers x, and checks x four ways.

The algebra is C43's, unchanged:

    s = k^-1 * (H(m) + x*r)  mod q

Subtract two signatures that share r (and therefore share k):

    k*(s1 - s2) = m1 - m2          mod q
    k = (m1 - m2) * (s1 - s2)^-1   mod q
    x = (s1*k - m1) * r^-1         mod q

Everything is mod q. s2 can be bigger than s1, and that is fine as long as the
subtraction happens mod q.

The real work is not the algebra, it is the file: 11 records, 55 possible pairs,
and only some of them share a nonce. Group by r first, then do the algebra. The
wrong move is grouping by message.
"""

import hashlib
import sys
from pathlib import Path

HEX_ALLOWED = "0123456789abcdefABCDEF"


def strip_hex(s):
    """The challenge page wraps params across lines. Join, then parse."""
    return int("".join(c for c in s if c in HEX_ALLOWED), 16)


# Domain parameters are the ones printed in challenge 43. C44 says "same domain
# parameters as the previous exercise", so they are copied, not regenerated.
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

# The published public key for this file, from the challenge page.
Y = strip_hex(
    "2d026f4bf30195ede3a088da85e398ef869611d0f68f07"
    "13d51c9c1a3a26c95105d915e2d8cdf26d056b86b8a7b8"
    "5519b1c23cc3ecdc6062650462e3063bd179c2a6581519"
    "f674a61f1d89a1fff27171ebc1b93d4dc57bceb7ae2430"
    "f98a6a4d83d8279ee65d71c1203d2c96d65ebbf7cce9d3"
    "2971c3de5084cce04a2e147821"
)

# What the challenge page says the answer must hash to.
EXPECTED_X_SHA1 = "ca8f6f7c66fa362d40760d135b763eb8527d3d52"

DATA = Path(__file__).resolve().parent.parent / "data" / "44.txt"

_PASS = 0
_FAIL = 0


def check(label, cond):
    """Every claim in this solver prints a line someone else can compare."""
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print(f"  ok   {label}: {cond}")
    else:
        _FAIL += 1
        print(f"  FAIL {label}: {cond}")
    return bool(cond)


def load_signatures(path):
    """Four lines per record: msg, s, r, m.

    `msg` keeps its trailing space, as the challenge says. It only reaches the
    page here for display; `m` is already the hash of the message with that
    space included, so the arithmetic never re-hashes it.
    """
    lines = [ln for ln in path.read_text().splitlines() if ln.strip()]
    recs = []
    for i in range(0, len(lines), 4):
        chunk = lines[i : i + 4]
        if len(chunk) < 4:
            break
        rec = {}
        for ln in chunk:
            key, _, val = ln.partition(":")
            rec[key.strip()] = val.lstrip(" ")
        recs.append(
            {
                "msg": rec["msg"],
                "s": int(rec["s"]),
                "r": int(rec["r"]),
                "m": int(rec["m"], 16),
            }
        )
    return recs


def recover(a, b):
    """Two signatures in, (k, x) out. Returns None when s1 == s2 mod q."""
    dm = (a["m"] - b["m"]) % Q
    ds = (a["s"] - b["s"]) % Q
    if ds == 0:
        return None
    k = dm * pow(ds, -1, Q) % Q
    x = (a["s"] * k - a["m"]) % Q * pow(a["r"], -1, Q) % Q
    return k, x


def verify(y, m, r, s):
    """Standard DSA verify, public data only: u1 = H*w, u2 = r*w, v = (g^u1 * y^u2 mod p) mod q."""
    w = pow(s, -1, Q)
    v = (pow(G, m * w % Q, P) * pow(y, r * w % Q, P)) % P % Q
    return v == r


def main():
    global _FAIL
    if not DATA.exists():
        print(f"missing data file: {DATA}")
        return 1
    recs = load_signatures(DATA)

    print()
    print("[1] the file, and the tell")
    check("records loaded", len(recs) == 11)
    by_r = {}
    for sig in recs:
        by_r.setdefault(sig["r"], []).append(sig)
    check("distinct r values", len(by_r) == 8)
    shared = {r: v for r, v in by_r.items() if len(v) > 1}
    check("r values used more than once", len(shared) == 3)
    for r, group in shared.items():
        print(f"  r  {r:050d}")
        for sig in group:
            print(f"     {sig['msg'][:46]:46s} s={sig['s']}")
    print(
        f"  n    {len(recs)} records, {len(by_r)} distinct r, "
        f"{len(shared)} r values carried by more than one record"
    )

    print()
    print("[2] the wrong move: group by message instead of by r")
    by_msg = {}
    for sig in recs:
        by_msg.setdefault(sig["msg"], []).append(sig)
    same_msg = [(v[0], v[1]) for v in by_msg.values() if len(v) > 1]
    check("messages that appear twice", len(same_msg) == 1)
    a, b = same_msg[0]
    got = recover(a, b)
    check("same-message pair has different r", a["r"] != b["r"])
    if got:
        k_bad, x_bad = got
        check("the formula returns k = 0, which no honest signer can use", k_bad == 0)
        check(
            "but that k does not reproduce either r",
            pow(G, k_bad, P) % Q not in (a["r"], b["r"]),
        )
        check("and g^x mod p is not the published y", pow(G, x_bad, P) != Y)
        check(
            "and that key does not verify the record it came from",
            not verify(pow(G, x_bad, P), a["m"], a["r"], a["s"]),
        )

    print()
    print("[3] the break: two inverses per colliding pair")
    # the sign control: does the subtraction go negative before the mod?
    neg = sum(
        1
        for g in shared.values()
        if g[0]["s"] - g[1]["s"] < 0 or g[0]["m"] - g[1]["m"] < 0
    )
    print(
        f"  sign   {neg} of {len(shared)} pairs subtract to a negative number "
        "before the mod"
    )
    results = []
    for r, group in shared.items():
        a, b = group[0], group[1]
        got = recover(a, b)
        if got is None:
            check(f"pair with r={r} is solvable", False)
            continue
        k, x = got
        check(f"r={str(r)[:12]}... recovered k reproduces r", pow(G, k, P) % Q == r)
        check(f"r={str(r)[:12]}... and x reproduces the published y", pow(G, x, P) == Y)
        results.append((r, k, x))

    print()
    print("[4] one key from three independent collisions")
    keys = {x for _, _, x in results}
    check("all colliding pairs give the same x", len(keys) == 1)
    # the disagreement control: swap m and s in the formula and the keys stop matching
    wrong = []
    for r0, group in shared.items():
        a0, b0 = group[0], group[1]
        kb = (a0["s"] - b0["s"]) * pow((a0["m"] - b0["m"]) % Q, -1, Q) % Q
        wrong.append((a0["s"] * kb - a0["m"]) * pow(r0, -1, Q) % Q)
    check(
        "a formula with m and s swapped gives a different key on every pair",
        len(set(wrong)) == len(wrong) and not set(wrong) & keys,
    )
    print(
        f"  wrong  {len(set(wrong))} distinct keys from {len(wrong)} pairs, "
        f"{len(set(wrong) & keys)} of them the real key"
    )
    check("every pair verified against y", len(results) == len(shared))
    x = keys.pop() if len(keys) == 1 else None
    if x is None:
        print("  FAIL the colliding pairs disagree on the key")
        _FAIL += 1
        return 1

    x_hex = f"{x:040x}"
    got_sha1 = hashlib.sha1(x_hex.encode()).hexdigest()
    print(f"  x      {x_hex}")
    check("sha1 of x as hex matches the challenge page", got_sha1 == EXPECTED_X_SHA1)
    print(f"  page said  {EXPECTED_X_SHA1}")

    print()
    print("[5] proof: sign something myself with x, verify against published y")
    msg = b"loki was here"
    h = int(hashlib.sha1(msg).hexdigest(), 16)
    k_new = int(hashlib.sha1(b"s6c44 control nonce").hexdigest(), 16) % Q
    r = pow(G, k_new, P) % Q
    s = pow(k_new, -1, Q) * (h + x * r) % Q
    check("my signature verifies under the published y", verify(Y, h, r, s))
    print(f"  sig r {r:040x}")
    print(f"      s {s:040x}")

    print()
    print("[6] control: honest nonces do not leak")
    k1 = int(hashlib.sha1(b"s6c44 honest nonce one").hexdigest(), 16) % Q
    k2 = int(hashlib.sha1(b"s6c44 honest nonce two").hexdigest(), 16) % Q
    m1 = int(hashlib.sha1(b"honest message one").hexdigest(), 16)
    m2 = int(hashlib.sha1(b"honest message two").hexdigest(), 16)
    r1 = pow(G, k1, P) % Q
    s1 = pow(k1, -1, Q) * (m1 + x * r1) % Q
    r2 = pow(G, k2, P) % Q
    s2 = pow(k2, -1, Q) * (m2 + x * r2) % Q
    check(
        "two honest signatures from the recovered key verify under y",
        verify(Y, m1, r1, s1) and verify(Y, m2, r2, s2),
    )
    check("the two honest signatures carry different r", r1 != r2)
    kh, xh = recover({"m": m1, "s": s1, "r": r1}, {"m": m2, "s": s2, "r": r2})
    check("the same formula does not return the private key", xh != x)
    check("the nonce it returns is neither real nonce", kh not in (k1, k2))

    print()
    print("[7] determinism")
    again = [recover(v0[0], v0[1]) for v0 in shared.values()]
    check("second recovery is the same integers", all(g[1] == e[2] for g, e in zip(again, results)))
    print(f"  x sha256 {hashlib.sha256(x_hex.encode()).hexdigest()[:16]}")

    print()
    print(f"{_PASS} passed, {_FAIL} failed")
    return 0 if _FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
