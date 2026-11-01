"""S6C42 - Bleichenbacher e=3 RSA signature forgery against a lax PKCS#1 v1.5 verifier.

    python3 solvers/s6c42.py

Stdlib only.

The challenge, in one line: forge a signature for "hi mom" that a lazily written
verifier accepts and a correct one rejects, with no private key.

Why it works: the lax verifier cubes the signature to recover the block, then only
looks at the front of it. It wants

    00 01 FF.. 00 ASN.1(HASH)

and it never checks how long the FF run is, and never looks past the hash. So a
block with a short FF run and garbage at the end is "valid" to it. And such a block
needs no signing key: pick any block, take its integer cube root, cube it back, and
you have an integer whose cube starts with what the verifier wants.

The one real constraint is room. If T is the wanted block with t filler bytes below
it, s = ceil(T^(1/3)) gives s^3 - T < 3*s^2, so everything inside that error region
is don't-care. The body therefore has to sit above it: t >= (2/3) * modulus bytes.
That leaves only a third of the block for the body, and the script measures where
that line falls for each configuration instead of quoting folklore.
"""

import hashlib
import random
import sys

MESSAGE = b"hi mom"

# RFC 3447 DigestInfo prefixes
DIGESTINFO = {
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
}


# --------------------------------------------------------------- number bits

def i2b(x, length):
    return x.to_bytes(length, "big")


def b2i(b):
    return int.from_bytes(b, "big")


def icbrt_floor(x):
    lo, hi = 0, 1 << ((x.bit_length() + 2) // 3 + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** 3 <= x:
            lo = mid
        else:
            hi = mid - 1
    return lo


def icbrt_ceil(x):
    s = icbrt_floor(x)
    return s if s ** 3 == x else s + 1


# ------------------------------------------------------------------- keygen

def is_probable_prime(n, rounds=32):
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


def gen_prime(nbits, seed):
    rng = random.Random(seed)
    while True:
        cand = rng.getrandbits(nbits) | (1 << (nbits - 1)) | 1
        if is_probable_prime(cand):
            return cand


def keygen(bits, seed, e=3):
    while True:
        seed += 1
        p = gen_prime(bits // 2, f"{seed} p")
        q = gen_prime(bits // 2, f"{seed} q")
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        if phi % e == 0:
            continue
        return {"n": n, "e": e, "d": pow(e, -1, phi), "bits": bits,
                "k": (n.bit_length() + 7) // 8}


# --------------------------------------------------------------- verifiers

def canonical_block(k, hash_name, message):
    """The real encoding: 00 01 FF.. 00 DigestInfo HASH, right-justified."""
    h = hashlib.new(hash_name, message).digest()
    ff = k - 3 - len(DIGESTINFO[hash_name]) - len(h)
    return b"\x00\x01" + b"\xff" * ff + b"\x00" + DIGESTINFO[hash_name] + h


def lax_verify(key, message, sig_int, hash_name, min_ff=1):
    """The bug. Cube, scan the front, stop paying attention after the hash."""
    k, n, e = key["k"], key["n"], key["e"]
    raw = i2b(pow(sig_int, e, n), k)
    if raw[:2] != b"\x00\x01":
        return False
    i = 2
    while i < k and raw[i] == 0xFF:
        i += 1
    if i - 2 < min_ff:
        return False
    if i >= k or raw[i] != 0x00:
        return False
    expected = DIGESTINFO[hash_name] + hashlib.new(hash_name, message).digest()
    return raw[i + 1:i + 1 + len(expected)] == expected


def strict_verify(key, message, sig_int, hash_name):
    """Compare the whole recovered block, every byte."""
    raw = i2b(pow(sig_int, key["e"], key["n"]), key["k"])
    return raw == canonical_block(key["k"], hash_name, message)


# ---------------------------------------------------------------- the forge

def forge(key, message, hash_name, nff):
    """Short FF run, real DigestInfo, zeros below. Cube root, cube back."""
    assert key["e"] == 3
    k = key["k"]
    body = (b"\x00\x01" + b"\xff" * nff + b"\x00" + DIGESTINFO[hash_name]
            + hashlib.new(hash_name, message).digest())
    tail = k - len(body)
    if tail < 0:
        return None, len(body), tail
    target = b2i(body) << (8 * tail)
    s = icbrt_ceil(target)
    return s, len(body), tail


def geometry(bits, hash_name, nff):
    k = bits // 8
    body = 2 + nff + 1 + len(DIGESTINFO[hash_name]) + hashlib.new(hash_name).digest_size
    tail = k - body
    need = (2 * k + 2) // 3
    return body, tail, need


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
    key = keygen(1024, 1337)

    head(1, "the key, and the two verifiers")
    check("n is 1024 bits", key["n"].bit_length(), 1024)
    check("e = 3", key["e"], 3)
    block = canonical_block(key["k"], "sha256", MESSAGE)
    real = pow(b2i(block), key["d"], key["n"])
    check("a genuine sha256 signature passes the strict verifier",
          strict_verify(key, MESSAGE, real, "sha256"))
    check("and the lax one", lax_verify(key, MESSAGE, real, "sha256", 8))
    print(f"  block {key['k']} bytes, starts {block[:4].hex()}, 8+ ff bytes required")
    print("  Lax: scan 00 01, skip ff, expect 00, read DigestInfo+hash, ignore the rest.")
    print("  Strict: rebuild the canonical block, compare all 128 bytes.")

    head(2, "the wrong move: sign something")
    pub = {"n": key["n"], "e": key["e"], "k": key["k"], "bits": key["bits"]}
    s_pub, _, _ = forge(pub, MESSAGE, "sha256", 8)
    check("forging from (n, e) alone gives the same integer as with the full key",
          s_pub == forge(key, MESSAGE, "sha256", 8)[0])
    print("  You cannot sign: no d, and factoring 1024 bits is not the attack here.")
    print("  The attack never asks the key anything. It builds the block it wants and")
    print("  inverts the cube, which is not a hard operation.")

    head(3, "the geometry: how much room a forgery needs")
    b1024, t1024, need1024 = geometry(1024, "sha256", 8)
    check(f"1024-bit sha256 body {b1024} bytes tail {t1024} needs {need1024}",
          t1024 >= need1024, False)
    b1s, t1s, need1s = geometry(1024, "sha1", 8)
    check(f"1024-bit sha1   body {b1s} bytes tail {t1s} needs {need1s}",
          t1s >= need1s, False)
    b2048, t2048, need2048 = geometry(2048, "sha256", 8)
    check(f"2048-bit sha256 body {b2048} bytes tail {t2048} needs {need2048}",
          t2048 >= need2048)
    print("  So the textbook '1024-bit, sha256, full 8-byte ff run' shape does not")
    print("  close: 66 bytes of room against 86 needed. The body has to fit in the")
    print("  top third of the block, and a sha256 DigestInfo plus hash is 51 bytes")
    print("  before you spend anything on 00 01, the ff run, or the 00 separator.")
    print("  Two ways out: a bigger modulus, or a shorter header.")

    head(4, "the forgery that fits: 2048-bit, sha256, 8 ff")
    key2 = keygen(2048, 4242)
    s2, body_len, tail = forge(key2, MESSAGE, "sha256", 8)
    check("the forged signature is not a genuine one",
          s2 == pow(b2i(canonical_block(key2["k"], "sha256", MESSAGE)), key2["d"], key2["n"]),
          False)
    check("the cube does not wrap the modulus", s2 ** 3 < key2["n"])
    check("lax verifier ACCEPTS the forgery", lax_verify(key2, MESSAGE, s2, "sha256", 8))
    check("strict verifier REJECTS it", strict_verify(key2, MESSAGE, s2, "sha256"), False)
    print(f"  body {body_len} bytes, {tail} bytes of garbage under it, sig {s2.bit_length()} bits")
    print("  No d involved. An integer cube root and a ceiling.")

    # The ceiling, and what the floor does instead: same target, same block,
    # two roundings. This is the one byte that decides whether it verifies.
    body_bytes = (b"\x00\x01" + b"\xff" * 8 + b"\x00" + DIGESTINFO["sha256"]
                  + hashlib.sha256(MESSAGE).digest())
    target_int = b2i(body_bytes) << (8 * tail)
    up = icbrt_ceil(target_int)
    dn = icbrt_floor(target_int)
    up_block = i2b(up ** 3, key2["k"])
    dn_block = i2b(dn ** 3, key2["k"])
    check("ceiling root: the cube keeps the body down to its last byte",
          up_block[:body_len] == body_bytes)
    check("floor root: the cube does not", dn_block[:body_len] == body_bytes, False)
    print(f"  body  ends {body_bytes[-4:].hex()}")
    print(f"  ceil  ends {up_block[body_len-4:body_len].hex()}   (error sits below the body)")
    print(f"  floor ends {dn_block[body_len-4:body_len].hex()}   (error has grown into the body's last byte)")
    print("  Floor is the rounding you would reach for by habit, and it costs exactly")
    print("  one byte: the last byte of the hash. The strict verifier compares that")
    print("  byte, so a floor-rooted forgery fails to verify while looking correct")

    head(5, "why the strict verifier rejects it")
    recovered = i2b(pow(s2, key2["e"], key2["n"]), key2["k"])
    want = canonical_block(key2["k"], "sha256", MESSAGE)
    body = (b"\x00\x01" + b"\xff" * 8 + b"\x00" + DIGESTINFO["sha256"]
            + hashlib.sha256(MESSAGE).digest())
    same = next((i for i in range(key2["k"]) if i >= len(body) or recovered[i] != body[i]), None)
    check("recovered block equals the forged body down to its last byte",
          recovered[:body_len] == body)
    check(f"first differing byte is past the body (byte {same} of {key2['k']})",
          same is not None and same >= body_len)
    print(f"  the forged body is {body_len} bytes; the canonical one {key2['k']} bytes,")
    print("  because the real encoding spends ~194 ff bytes and this one spends 8.")
    print("  Both carry the same DigestInfo and hash. The lax verifier reads the hash")
    print("  and stops; the strict one compares 256 bytes and sees the short padding.")

    head(6, "controls: the verifiers are not simply broken")
    check("a genuine signature of the message still passes strict",
          strict_verify(key2, MESSAGE, pow(b2i(canonical_block(key2["k"], "sha256", MESSAGE)),
                                           key2["d"], key2["n"]), "sha256"))
    other = pow(b2i(canonical_block(key2["k"], "sha256", b"hi dad")), key2["d"], key2["n"])
    check("a signature for 'hi dad' is rejected by lax (message binding holds)",
          lax_verify(key2, MESSAGE, other, "sha256", 8), False)
    check("a 1-ff forgery is rejected when the verifier demands 8",
          lax_verify(key2, MESSAGE, forge(key2, MESSAGE, "sha256", 1)[0], "sha256", 8),
          False)
    print("  Lax is not a rubber stamp: it still binds the hash to the message and")
    print("  still enforces the minimum ff count. It fails at exactly one place: it")
    print("  never checks that the ff run reaches the block boundary.")

    head(7, "determinism")
    key3 = keygen(2048, 4242)
    s3, _, _ = forge(key3, MESSAGE, "sha256", 8)
    check("second keygen gives the same n", key3["n"] == key2["n"])
    check("second forgery is the same integer", s3 == s2)
    h = hashlib.sha256(i2b(s2, key2["k"])).hexdigest()[:16]
    print(f"  sig sha256 {h}")
    print("  Same seeds, same bytes. Run it twice and compare.")

    print(f"\n{passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
