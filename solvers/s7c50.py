#!/usr/bin/env python3
"""Cryptopals Set 7 / Challenge 50 -- hashing with CBC-MAC.

    pip install pycryptodome
    python3 solvers/s7c50.py

The challenge hands you a snippet of JavaScript and its CBC-MAC under the key
"YELLOW SUBMARINE" with a zero IV. The task is a second message with the same
MAC that is still valid JavaScript and alerts something else.

Four things get printed here, in this order:
  1. which padding rule reproduces the published hash (only PKCS#7 does),
  2. the naive splice, which fails, because CBC-MAC's state is not something
     you can cut and paste,
  3. the forgery, whose MAC equals the published hash on both runs, and
  4. the derivation in `## Why it works`, one operand at a time, plus the chain
     unwinding back to the zero IV.

The key is public in this challenge, so the forgery decrypts one block. That is
the point the challenge is making: a MAC is not a hash. Nobody verifies a
CBC-MAC without the key, and once the key is public the "hash" it produces is
not a one-way function at all.
"""

import string

from Crypto.Cipher import AES

KEY = b"YELLOW SUBMARINE"
PUBLISHED = "296b8d7cb78a243dda4d0a61d33bbdd1"
VICTIM = b"alert('MZA who was that?');\n"
ALERT = b"alert('Ayo, the Wu is back!');//"


def enc(block):
    return AES.new(KEY, AES.MODE_ECB).encrypt(block)


def dec(block):
    return AES.new(KEY, AES.MODE_ECB).decrypt(block)


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def pkcs7(msg):
    n = 16 - len(msg) % 16
    return msg + bytes([n]) * n


def zeros(msg):
    return msg + b"\x00" * (-len(msg) % 16)


def iso7816(msg):
    r = -len(msg) % 16
    if r == 0:
        r = 16
    return msg + b"\x80" + b"\x00" * (r - 1)


def chain(msg):
    """CBC chain state after msg. msg must already be a whole number of blocks."""
    assert len(msg) % 16 == 0, "chain() does not pad; that is the point"
    state = b"\x00" * 16
    for i in range(0, len(msg), 16):
        state = enc(xor(state, msg[i:i + 16]))
    return state


def cbc_mac(msg, pad=pkcs7):
    return chain(pad(msg))


def forge():
    """Return (forged_bytes, forced_block). Deterministic: same input, same bytes."""
    padblock = bytes([16]) * 16
    s = chain(ALERT)
    x = xor(s, dec(xor(dec(bytes.fromhex(PUBLISHED)), padblock)))
    return ALERT + x, x


def exercise():
    """Why the 0x0a check in step 4 is load-bearing, and why flipping it alone
    changes nothing.

    The forced block is a function of the prefix, so the shipped forgery has
    exactly one tail and it contains no 0x0a. Allowing 0x0a in the check
    therefore cannot change the file: there is nothing for the check to reject.
    To see a tail that breaks the script you have to move the prefix. This
    search is deterministic (base-52 counter over a fixed alphabet), so the
    second block below is the same bytes on any machine.
    """
    padblock = bytes([16]) * 16
    target = xor(dec(bytes.fromhex(PUBLISHED)), padblock)
    fixed = dec(target)
    alphabet = string.ascii_letters + " "

    def body(n):
        out = []
        for _ in range(20):
            out.append(alphabet[n % len(alphabet)])
            n //= len(alphabet)
        return "".join(out)

    for n in range(20000):
        prefix = ("alert('%s');//" % body(n)).encode()
        x = xor(chain(prefix), fixed)
        i = x.find(b"\x0a")
        if i >= 0 and all(32 <= b < 127 for b in x[i + 1:]) and x[i + 1:]:
            digest = cbc_mac(prefix + x).hex()
            tail = xor(chain(ALERT), fixed)
            print("exercise: the 0x0a check is load-bearing")
            print("  shipped tail          : no 0x0a, so allowing 0x0a changes nothing"
                  if not any(b in (0x0A, 0x0D) for b in tail) else
                  "  shipped tail          : contains a line terminator")
            print("  searched prefix       : %s" % prefix.decode())
            print("  forced block          : %s  contains 0x0a: True" % x.hex())
            print("  MAC                   : %s  == published: %s"
                  % (digest, digest == PUBLISHED))
            return
    print("exercise: no prefix found in the search bound")


def derivation():
    """The two arithmetic claims in `## Why it works`, printed operand by operand.

    The file states X = s xor D( D(published) xor 0x10*16 ) and states that
    CBC-MAC on equal-length inputs is injective because each step is a
    permutation. Both are checkable by a reader with `openssl enc -d`; this
    prints the intermediate values so there is something to check against.
    """
    padblock = bytes([16]) * 16
    s = chain(ALERT)
    d1 = dec(bytes.fromhex(PUBLISHED))
    d2 = xor(d1, padblock)
    d3 = dec(d2)
    x = xor(s, d3)
    print("derivation operand by operand")
    print("  s, chain state after the 32-byte prefix : %s" % s.hex())
    print("  D(published)                           : %s" % d1.hex())
    print("  D(published) xor 0x10*16               : %s" % d2.hex())
    print("  D(that)                                : %s" % d3.hex())
    print("  s xor D(that)                          : %s  == forced block: %s"
          % (x.hex(), x == forge()[1]))
    print()
    padded = pkcs7(VICTIM)
    m1, m2 = padded[:16], padded[16:]
    c1 = xor(dec(chain(padded)), m2)
    iv = xor(dec(c1), m1)
    print("unwinding the victim's MAC")
    print("  D(mac) xor second block                : %s" % c1.hex())
    print("  D(that) xor first block                : %s  is the zero IV: %s"
          % (iv.hex(), iv == b"\x00" * 16))
    print()


def main():
    print("victim         : %d bytes, PKCS#7 adds %d -> %d bytes"
          % (len(VICTIM), 16 - len(VICTIM) % 16, len(pkcs7(VICTIM))))
    print()
    print("which padding rule reproduces the published hash")
    for name, fn in (("pkcs7", pkcs7), ("zeros", zeros), ("iso7816", iso7816)):
        digest = cbc_mac(VICTIM, fn).hex()
        print("  %-8s: %s  %s" % (name, digest, "MATCH" if digest == PUBLISHED else "no"))
    print("  published: %s" % PUBLISHED)
    print()

    # The move that looks right and is not: glue the new snippet onto the padded
    # victim. The MAC then depends on a chain state you cannot control.
    naive = pkcs7(VICTIM) + ALERT
    naive_mac = cbc_mac(naive).hex()
    print("wrong move: splice the new snippet after the padded victim")
    print("  naive splice MAC : %s  == published: %s"
          % (naive_mac, naive_mac == PUBLISHED))
    print("  the victim's MAC is a state, not a block: appending changes it")
    print()

    # The forgery. VICTIM and ALERT are both block-aligned prefixes, so after
    # ALERT we are at a state s we can compute. One block X follows, then the
    # block PKCS#7 adds because the length is aligned. Solve for X:
    #   enc( enc( s xor X ) xor 0x10*16 ) = published
    #   X = s xor dec( dec(published) xor 0x10*16 )
    forged, x = forge()

    print("the forgery")
    print("  prefix (%d bytes): %s" % (len(ALERT), ALERT.decode()))
    print("  forced block (%d bytes): %s" % (len(x), x.hex()))
    print("  file           : %d bytes, PKCS#7 adds 16 -> %d bytes, %d blocks"
          % (len(forged), len(pkcs7(forged)), len(pkcs7(forged)) // 16))
    print("  as bytes       : %r" % forged)
    for run in (1, 2):
        digest = cbc_mac(forged).hex()
        print("  MAC run %d      : %s  == published: %s"
              % (run, digest, digest == PUBLISHED))
    tail_clean = not any(b in (0x0A, 0x0D) for b in x)
    print("  tail has no line terminator (stays inside the // comment): %s"
          % tail_clean)
    print()
    print("Both runs equal the published hash. The file is %d bytes of valid"
          % len(forged))
    print("JavaScript: the forged bytes sit inside a // comment that runs to EOF.")
    print()
    derivation()
    exercise()


if __name__ == "__main__":
    main()
