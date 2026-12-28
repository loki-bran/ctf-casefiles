"""S5C39 - Implement RSA, then look at what it does not give you.

    python3 solvers/s5c39.py

Stdlib only. Text is written twice; crypto is never written.

Two things this file is not:
  - a fresh key on every run. p and q are pinned hex below, derived by hashing a
    seed string (the derivation is in the case file). Pinned so your run and mine
    print the same numbers. A real keygen draws its primes from os.urandom.
  - a padding implementation you should ship. PKCS#1 v1.5 is here because the
    challenge is to build it and because its failure is the next challenge.
    RSA-OAEP is what you use if the answer has to be "safe".

Every printed line is a structural fact (lengths, byte comparisons, booleans),
never random padding bytes, so two runs are identical.
"""

import hashlib
import os
import random
import sys

# ---------------------------------------------------------------- the numbers

# 512-bit primes, each the first candidate above a threshold that passes
# Miller-Rabin. Derivation: sha256(f"loki s5c39 p|0|0"), sha256(...|0|1")
# concatenated to 64 bytes, top and bottom bits forced to 1.
P = int(
    "c1d7e03d8d755ba45abd275fef5764d0bd4be0aaa3a8310252ddef9ceccd5c57"
    "2c1b4f0ff39ea0da9a2cae269ceb20e774ae928570abb3b776a31d3182d8434f", 16)
Q = int(
    "d0997cde35b6161b8eb1db37d1344f2660763f3785244c412aaaa1738220b8ae"
    "ca143929b76ac3d5ea95c4e33b302dfdadb50fdc6b658bed19272f53adb1d7fb", 16)

E = 65537


def is_probable_prime(n, rounds=40):
    """Miller-Rabin. A liar is possible in principle; 2^-80 is not a worry here."""
    if n < 2:
        return False
    for sp in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47):
        if n % sp == 0:
            return n == sp
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    # witness choice seeded by n, so this function is a function of its input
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


def prime_from_seed(tag, bits=512):
    """Rebuild the pinned prime from its seed string.

    The pins are checkable, not just asserted: this recomputes the candidate,
    so you can see P is what the seed produces and not a number chosen to have
    a useful weakness. A real keygen draws from os.urandom instead.
    """
    i = 0
    while True:
        raw = b"".join(
            hashlib.sha256(f"{tag}|{i}|{j}".encode()).digest()
            for j in range(bits // 256)
        )
        cand = int.from_bytes(raw, "big") | (1 << (bits - 1)) | 1
        if is_probable_prime(cand):
            return cand
        i += 1


def keygen(p, q, e=E):
    n = p * q
    lam = (p - 1) * (q - 1) // gcd(p - 1, q - 1)   # Carmichael, not phi
    d = pow(e, -1, lam)                            # raises if e shares a factor
    return (e, n), (d, n)


def gcd(a, b):
    while b:
        a, b = b, a % b
    return a


def enc(m, pub):
    e, n = pub
    if not 0 <= m < n:
        raise ValueError("message integer out of range")
    return pow(m, e, n)


def dec(c, priv):
    d, n = priv
    return pow(c, d, n)


# ------------------------------------------------------------ PKCS#1 v1.5

K = 128  # bytes per block: n is 1024 bits


def pkcs1_pad(msg, k, rng=os.urandom):
    """EM = 0x00 || 0x02 || PS || 0x00 || msg, PS at least 8 bytes, no zero in PS."""
    if len(msg) > k - 11:
        raise ValueError("message too long for RSA block")
    ps_len = k - len(msg) - 3
    ps = bytearray()
    while len(ps) < ps_len:
        b = rng(1)
        if b != b"\x00":
            ps += b
    return b"\x00\x02" + bytes(ps) + b"\x00" + msg


def pkcs1_unpad(em):
    """Return the message, or raise ValueError naming the exact check that failed."""
    if len(em) != K:
        raise ValueError("bad length")
    if em[0] != 0x00:
        raise ValueError("first byte not 0x00")
    if em[1] != 0x02:
        raise ValueError("block type not 0x02 (this is a signature block)")
    sep = em.find(b"\x00", 2)
    if sep < 0:
        raise ValueError("no 0x00 separator")
    if sep - 2 < 8:
        raise ValueError("PS shorter than 8 bytes")
    return em[sep + 1:]


def encrypt_padded(msg, pub, rng=os.urandom):
    return enc(int.from_bytes(pkcs1_pad(msg, K, rng), "big"), pub)


def decrypt_padded(c, priv):
    em = dec(c, priv).to_bytes(K, "big")
    return pkcs1_unpad(em)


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
    head(1, "keygen on pinned primes")
    check("P probable prime", is_probable_prime(P))
    check("Q probable prime", is_probable_prime(Q))
    check("P is the seed's own output", prime_from_seed("loki s5c39 p") == P)
    check("Q is the seed's own output", prime_from_seed("loki s5c39 q") == Q)
    check("P != Q", P != Q)
    pub, priv = keygen(P, Q)
    e, n = pub
    d, _ = priv
    print(f"  n = {n.bit_length()} bits, e = {e}, d = {d.bit_length()} bits")
    rng = random.Random(20261030)
    ok = sum(dec(enc(r, pub), priv) == r for r in [rng.randrange(2, n) for _ in range(200)])
    check("200 random round-trips", ok, 200)

    head(2, "textbook RSA: no padding, so the map is a function of the message")
    m = 123456789
    c = enc(m, pub)
    check("m = 123456789 round-trips", dec(c, priv), m)
    print(f"  c(123456789) starts {c.to_bytes(K, 'big').hex()[:16]}")
    print("  ^ the same every run, because nothing random went into it")

    head(3, "the wrong move: multiplying two ciphertexts multiplies the plaintexts")
    c1, c2 = enc(2, pub), enc(3, pub)
    check("dec(c1*c2 mod n) == 6, attacker never saw d", dec((c1 * c2) % n, priv), 6)
    c1, c2 = enc(12345, pub), enc(2, pub)
    check("dec(c(12345)*c(2)) == 24690", dec((c1 * c2) % n, priv), 24690)
    print("  So a ciphertext is not a sealed box. Anyone can turn a number the")
    print("  receiver will read into twice that number, without the key.")

    print("  Same hole, signature side: a signature is m^d, and ^d is multiplicative.")
    # setup, not attack: these two stand in for signatures the attacker was handed
    s111, s222 = pow(111, d, n), pow(222, d, n)
    forged = (s111 * s222) % n
    check("verify(forged) == 111*222", pow(forged, e, n), 111 * 222)
    print("  The attack is the multiply. The two signatures had to come from")
    print("  somewhere; after that, m = 24642 arrives signed and nobody signed it.")

    head(4, "PKCS#1 v1.5 padding: 0x00 0x02 || random nonzero PS || 0x00 || msg")
    msg = b"meet at the pier"
    em = pkcs1_pad(msg, K)
    ps = em[2:em.find(b"\x00", 2)]
    check("block is 128 bytes", len(em), K)
    check("PS length for a 16-byte message", len(ps), K - 16 - 3)
    check("PS has no zero byte", b"\x00" not in ps)
    check("unpad(EM) == message", pkcs1_unpad(em), msg)
    cA, cB = encrypt_padded(msg, pub), encrypt_padded(msg, pub)
    check("two encryptions of the same message differ", cA != cB)
    check("both still decrypt to the message",
          decrypt_padded(cA, priv) == decrypt_padded(cB, priv) == msg)
    print("  That difference is the whole defence against [3]: you cannot predict")
    print("  what dec(c*2) does, because the padding is unknown to you.")

    head(5, "the answer to [3], counted instead of asserted")
    trials = 500
    accepted_products = 0
    started_0002 = 0
    for _ in range(trials):
        c1 = encrypt_padded(msg, pub)
        c2 = encrypt_padded(b"pay 10", pub)
        em_x = dec((c1 * c2) % n, priv).to_bytes(K, "big")
        started_0002 += em_x[:2] == b"\x00\x02"
        try:
            pkcs1_unpad(em_x)
            accepted_products += 1
        except ValueError:
            pass
    check(f"{trials} products of two padded blocks, accepted as a message",
          accepted_products, 0)
    check(f"  of those {trials}, ones that started 0x00 0x02", started_0002, 0)
    print("  So 0 of 500 is 500 tries at a door that opens for roughly one block")
    print("  in 200,000, not a product being specially refused. The door is width:")
    rng2 = random.Random(0x5355)
    N = 2_000_000
    hits, passes, deaths = 0, 0, {}
    for _ in range(N):
        block = rng2.getrandbits(8 * K).to_bytes(K, "big")
        if block[:2] == b"\x00\x02":
            hits += 1
            try:
                pkcs1_unpad(block)
                passes += 1
            except ValueError as exc:
                deaths[str(exc)] = deaths.get(str(exc), 0) + 1
    check(f"uniform blocks in {N:,} that clear the first two-byte test", hits, 27)
    check(f"  ...of those {hits}, blocks the whole check accepts", passes, 10)
    rest = ", ".join(f"{k} ({v})" for k, v in sorted(deaths.items()))
    print(f"  the other {hits - passes} died on: {rest}")
    print("  So the whole check is a fixed-width shape door, measured at about one")
    print("  block in 200,000 rather than asserted. Multiplying does not make a")
    print("  block cleverer than that door. What walks a plaintext out is asking")
    print("  the check one yes/no question at a time, about 2^16 of them, next file.")

    head(6, "what the padding check catches, and what it blesses")
    bad = {
        "first byte 0x01": b"\x01" + em[1:],
        "block type 0x01 (signature block)": b"\x00\x01" + em[2:],
        "no separator at all": b"\x00\x02" + b"\xAA" * (K - 2),
        "PS of 4 bytes only": b"\x00\x02" + b"\xAA" * 4 + b"\x00" + b"x" * (K - 7),
        "wrong length": em[:-1],
    }
    for why, block in bad.items():
        try:
            pkcs1_unpad(block)
            print(f"  FAIL {why}: accepted")
            globals()["failed"] += 1
        except ValueError as exc:
            print(f"  ok   rejected: {why}  ({exc})")
            globals()["passed"] += 1

    # what it does not catch: corruption anywhere that keeps the structure valid.
    # The flip must not leave a zero byte: a 0x00 inside PS reads as the
    # separator, and the run dies on "PS shorter than 8 bytes" instead of
    # printing the check below. One PS byte in 255 is 0xFF, and on that byte
    # XOR 0xFF would do exactly that; XOR 0x01 is still a flip, still one byte,
    # and cannot make a zero from a nonzero.
    noisy_ps = bytearray(em)
    flip = 0x01 if noisy_ps[3] == 0xFF else 0xFF
    noisy_ps[3] ^= flip
    check("byte flipped inside PS still unpads to the same message",
          pkcs1_unpad(bytes(noisy_ps)), msg)
    noisy_msg = bytearray(em)
    noisy_msg[-1] ^= 0xFF
    check("byte flipped in the message silently returns a different message",
          pkcs1_unpad(bytes(noisy_msg)) != msg)
    print("  No integrity. A valid padding check is not a valid proof of anything.")

    head(7, "limits, stated rather than papered over")
    print("  - This proves nothing about the sender. It is encryption only.")
    print("  - v1.5 is broken in practice, but not by [3]: by the fact that a")
    print("    server which says 'bad padding' or 'bad length' answers one bit")
    print("    per query. An attacker walks the plaintext out in ~2^16 of those.")
    print("    That attack is not implemented here; it is the next challenge.")
    print("  - Real use: RSA-OAEP. Encryption alone is still not a signature.")

    print(f"\n{passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
