"""S6C41 - Unpadded message recovery oracle: the signature is the plaintext.

    python3 solvers/s6c41.py

Stdlib only.

The challenge, in one line: a server will sign any integer you hand it, with no
padding and no checks. Hand it a ciphertext instead of a message, and the
"signature" that comes back IS the plaintext. No private key on the attacking
side, no factoring, one call.

Two things this file is not:
  - random. Every prime is derived from a pinned seed string and rebuilt on
    every run, the plaintext is a fixed 90-byte text, and no key bytes are
    printed, so two runs are byte-identical.
  - a general RSA toolkit. One key, one oracle, one call.

What makes it different from the broadcast attack (S5C40): that one needed a
small e and three recipients. This one needs one key and e = 65537 is fine. It
is not arithmetic that breaks here, it is a service that answers the wrong
question.
"""

import hashlib
import random
import sys

E = 65537
BITS = 1024
K = BITS // 8  # 128 bytes per modulus

MESSAGE = (
    b"the letter arrived already opened and the reader signed it anyway. "
    b"he kept the envelope."
)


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

    avoid_mod/avoid_val skips candidates in one residue class. Needed for
    e = 3, where p = 1 mod 3 would make gcd(3, p-1) = 3 and d would not exist.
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


def _gcd(a, b):
    while b:
        a, b = b, a % b
    return a


def keygen(tag, e=E):
    skip = 3 if e == 3 else None
    p, s1 = prime_from_seed(tag + " p", avoid_mod=skip, avoid_val=1 if skip else None)
    q, s2 = prime_from_seed(tag + " q", avoid_mod=skip, avoid_val=1 if skip else None)
    if p == q:
        raise SystemExit("seed collision, change the tag")
    lam = (p - 1) * (q - 1) // _gcd(p - 1, q - 1)
    return {"p": p, "q": q, "n": p * q, "e": e, "d": pow(e, -1, lam),
            "skipped": s1 + s2}


def iroot(n, k):
    """Largest integer r with r**k <= n, by bisection. Only used to show a miss."""
    if n < 2:
        return n
    lo, hi = 1, 1 << ((n.bit_length() // k) + 2)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if pow(mid, k) <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo


# ------------------------------------------------------- the server and the rules

def sign_raw(key, x):
    """A full-domain signing oracle with no padding and no questions asked.

    This is the whole defect: the thing it is asked to sign is an integer, not
    a message, and it applies the private key to it anyway.
    """
    return pow(x, key["d"], key["n"])


def verify_raw(key, msg_int, sig):
    return pow(sig, key["e"], key["n"]) == msg_int % key["n"]


def pkcs1_encode(msg, k):
    """00 02 PS 00 M -- the block a v1.5 signer is supposed to demand."""
    if len(msg) > k - 11:
        raise ValueError("too long for one block")
    ps = bytes([0x5A]) * (k - len(msg) - 3)
    return b"\x00\x02" + ps + b"\x00" + msg


def sign_strict(key, block):
    """The same key, behind the check that kills step 4.

    It will only apply d to a well-formed v1.5 block. Anything else is refused
    before the private key is touched.
    """
    if len(block) != K or block[0] != 0x00 or block[1] != 0x02:
        return None, "block is not 00 02 ..."
    try:
        sep = block.index(b"\x00", 2)
    except ValueError:
        return None, "no 00 separator"
    if sep < 10:
        return None, f"padding string shorter than 8 bytes ({sep - 2})"
    return pow(int.from_bytes(block, "big"), key["d"], key["n"]), "signed"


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
    head(1, "two machines, one key")
    key = keygen("loki s6c41 key")
    check("n is 1023 or 1024 bits", key["n"].bit_length() in (BITS, BITS - 1))
    check("e*d = 1 mod lambda", (key["e"] * key["d"]) % ((key["p"] - 1) * (key["q"] - 1) // _gcd(key["p"] - 1, key["q"] - 1)), 1)
    sample = int.from_bytes(b"ping", "big")
    check("an honest signature verifies", verify_raw(key, sample, sign_raw(key, sample)))
    check("an honest signature is not the message", sign_raw(key, sample) == sample, False)
    print(f"  n {key['n'].bit_length()} bits  e {key['e']}  block {K} bytes")
    print("  The service: 'give me an integer, I will apply d to it.'")
    print("  No padding check, no length limit, no list of allowed messages.")

    head(2, "what the attacker holds")
    m = int.from_bytes(MESSAGE, "big")
    c = pow(m, key["e"], key["n"])
    check("message fits in one block", len(MESSAGE) < K)
    check("ciphertext is not the message", c != m)
    check("ciphertext does not verify as a signature of the message",
          verify_raw(key, m, c), False)
    print(f"  message {len(MESSAGE)} bytes  c {c.bit_length()} bits")
    print("  Stock on hand: n, e, c. Not d. Not p. Not q. Not the message.")

    head(3, "the wrong move: reuse the last rung")
    r = iroot(c, key["e"])
    check("c is an exact 65537th power", pow(r, key["e"]) == c, False)
    check("integer 65537th root of c recovers the message", r == m, False)
    print(f"  a 1024-bit number has a 65537th root only if it is 1; root found {r}")
    print("  This is the S5C40 instinct, and it is right to check it: that attack")
    print("  rooted m^3 because m^3 had never been wrapped. Here c = m^e mod n.")
    print("  The wrap is a multiple of n and the root of the wrapped number is junk.")

    head(4, "the break: hand the ciphertext to the oracle")
    s = sign_raw(key, c)
    check("oracle signed it without asking what it was", s != 0)
    check("what came back is smaller than n", s < key["n"])
    check("the 'signature' equals the plaintext integer", s == m)
    got = s.to_bytes((s.bit_length() + 7) // 8, "big")
    check("byte-exact plaintext", got == MESSAGE)
    print(f"  plaintext  {got.decode()}")
    print(f"  sha256     {hashlib.sha256(got).hexdigest()[:16]}")
    print("  One call. The attacker never used d; the server did, on the attacker's")
    print("  behalf. The message was never signed, it was unwrapped.")

    head(5, "why, walked on small numbers")
    # Textbook toy key, small enough to print every intermediate value.
    tp, tq, te = 61, 53, 17
    tn = tp * tq
    tlam = (tp - 1) * (tq - 1) // _gcd(tp - 1, tq - 1)
    td = pow(te, -1, tlam)
    tm = 65
    tc = pow(tm, te, tn)
    print(f"  p {tp} q {tq} n {tn} e {te} d {td} lambda {tlam}")
    print(f"  message m {tm}  ->  c = m^e mod n = {tm}^{te} mod {tn} = {tc}")
    print(f"  oracle: c^d mod n = {tc}^{td} mod {tn} = {pow(tc, td, tn)}")
    check("toy: the oracle's answer is the message", pow(tc, td, tn) == tm)
    print(f"  hand it m instead: m^d mod n = {tm}^{td} mod {tn} = {pow(tm, td, tn)}")
    check("toy: signing the message itself does not return it", pow(tm, td, tn) == tm, False)
    print("  So the input matters, and only one input unwraps: give it c and you")
    print("  get m back. Here is why the same operation does that.")
    print("  c^d = (m^e)^d = m^(e*d) = m^(1 + k*lambda)")
    print("  = m * (m^lambda)^k = m, because m < n and every m^lambda is 1 mod n.")
    print("  A ciphertext and a message are the same kind of object to this key:")
    print("  two integers under n. So 'unwrap' and 'sign' are the same operation.")

    head(6, "this one does not need a small e")
    key3 = keygen("loki s6c41 key", e=3)
    check("the e = 3 key is a different modulus", key3["n"] != key["n"])
    c3 = pow(m, 3, key3["n"])
    s3 = sign_raw(key3, c3)
    check("e = 3: the same one call recovers the message", s3 == m)
    check("e = 3: byte-exact", s3.to_bytes(len(MESSAGE), "big") == MESSAGE)
    print("  S5C40 needed e = 3 AND three recipients. This needs neither, and")
    print("  e = 65537 works exactly as well. That is how you tell the two breaks")
    print("  apart: one is arithmetic you can get lucky with, one is a service.")

    head(7, "control: the same key, behind the check that ends it")
    block = pkcs1_encode(MESSAGE, K)
    sig_ok, why = sign_strict(key, block)
    check("strict signer accepts a v1.5 block", sig_ok is not None)
    check("strict signer verifies against the decoded block",
          pow(sig_ok, key["e"], key["n"]) == int.from_bytes(block, "big"))
    raw_block = c.to_bytes(K, "big")
    sig_bad, why_bad = sign_strict(key, raw_block)
    check("strict signer refuses the ciphertext", sig_bad is None)
    print(f"  refusal reason: {why_bad}")
    print("  A padded ciphertext does not start with 00 02, so the request never")
    print("  reaches d. The oracle still exists; it just answers a narrower")
    print("  question, and the narrow question is not the one worth asking.")
    # "never reaches d" is a claim about the order of the checks, so it is
    # measured instead of asserted: swap d for None and a single pow() call
    # would blow up. If the run finishes, the refusals never got that far.
    dead = dict(key)
    dead["d"] = None

    def refused_without_d(block):
        try:
            return sign_strict(dead, block)[0] is None
        except TypeError:
            return False

    touched = sum(1 for i in range(512) if not refused_without_d((c + i).to_bytes(K, "big")))
    check("512 raw integers refused with d replaced by None (d never touched)",
          touched, 0)
    # And how wide is the door it leaves open? Count uniform blocks that pass
    # the shape test, from a pinned stream so the number repeats.
    rnd = random.Random(41041)
    blocks = [rnd.getrandbits(8 * K).to_bytes(K, "big") for _ in range(65536)]
    shaped = [b for b in blocks if b[0] == 0x00 and b[1] == 0x02]
    reasons = {}
    signed = 0
    for b in shaped:
        sig, why = sign_strict(key, b)
        reasons[why] = reasons.get(why, 0) + 1
        signed += sig is not None
    print(f"  65536 uniform blocks: {len(shaped)} start with 00 02, {signed} of those signed")
    for why, n in sorted(reasons.items()):
        print(f"    {why}: {n}")
    check("the shape test is a filter, not a message check", signed >= 1)
    # How wide is that door, really? The count above mixes two questions: how
    # often a random block starts 00 02, and how often a block that starts 00 02
    # survives the rest of the shape. Two blocks cannot separate a door one
    # percent wide from one 99 percent wide. So sample the second question on its
    # own: force the prefix, count the passes, and print the rate beside it.
    # The joint number is the product: prefix rate x this rate.
    rnd2 = random.Random(41042)
    SAMPLE = 4096
    forced = [b"\x00\x02" + rnd2.getrandbits(8 * (K - 2)).to_bytes(K - 2, "big")
              for _ in range(SAMPLE)]
    forced_signed = sum(1 for b in forced if sign_strict(key, b)[0] is not None)
    rate = forced_signed / SAMPLE
    sigma = (rate * (1 - rate) / SAMPLE) ** 0.5
    print(f"  {SAMPLE} blocks forced to start 00 02: {forced_signed} signed = {rate:.1%} (+- {sigma:.1%} at one sigma)")
    if forced_signed:
        print(f"  door width = {rate:.3f} x 2^-16 = 1 signable block in {round(65536 * SAMPLE / forced_signed):,}")
    check("the uniform sample counted the prefix, not the door", forced_signed > len(shaped))
    # And the other shape of refusal: sign a digest, hand back the struct.
    h = hashlib.sha256(MESSAGE).digest()
    digest_block = pkcs1_encode(h, K)
    sig_d, _ = sign_strict(key, digest_block)
    check("a hash-signature also survives the fix", sig_d is not None)
    decoded = pow(sig_d, key["e"], key["n"]).to_bytes(K, "big")
    check("its plaintext is a digest struct, not the message", decoded[2:].split(b"\x00", 1)[-1] == h)
    print("  So the rule that closes it is not 'sign nothing'. It is: sign only")
    print("  what decodes as a structure you built, and never sign a bare integer.")

    head(8, "determinism")
    key2 = keygen("loki s6c41 key")
    check("second keygen gives the same n", key2["n"] == key["n"])
    s2 = sign_raw(key2, pow(m, key2["e"], key2["n"]))
    check("second run's answer is the same integer", s2 == s)
    check("second run's plaintext matches", s2.to_bytes(len(MESSAGE), "big") == MESSAGE)
    print("  Same seeds, same key, same bytes. A break you cannot repeat is a")
    print("  story, not a break.")

    print(f"\n{passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
