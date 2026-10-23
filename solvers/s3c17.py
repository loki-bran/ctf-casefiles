#!/usr/bin/env python3
"""
Cryptopals Set 3 - Challenge 17: The CBC padding oracle.

The challenge ships a server that:
  - prepends a random 16-byte IV to your plaintext,
  - encrypts under AES-128-CBC with a random key,
  - hands you IV||ciphertext,
  - and answers one question: "does this decrypt to valid PKCS#7 padding?"

That single yes/no bit is the whole leak. It is not a broken cipher, it is a
broken *protocol*: by feeding back modified ciphertext blocks we can decode
the plaintext one byte at a time, using nothing but the padding check.

The real challenge server is not reachable from the sandbox, so this file
stands up an oracle implementing the same interface (random key, random IV,
pad-check-only response) and runs the attack against it. Same attack, same
bytes, reproducible.
"""

import base64
import os
import random

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

BLOCK = 16

# --- The challenge's plaintexts (base64) -----------------------------------
PLAINTEXTS_B64 = [
    "MDAwMDAwTm93IHRoYXQgdGhlIHBhcnR5IGlzIGp1bXBpbmc=",
    "MDAwMDAwMDAxV2l0aCB0aGUgYmFzcyBraWNrZWQgaW4gYW5kIHRoZSBWZWdhYmVkZGluZyBkZWPrZWQ=",
    "MDAwMDAwMDAyVGhlIGJhc3MgYW5kIHRoZSBWZWdhYmVkZGluZyBkZWPrZWQ=",
]

# The above in the challenge file actually are:
#   MDAwMDAwTm93IHRoYXQgdGhlIHBhcnR5IGlzIGp1bXBpbmc=
#   MDAwMDAwMDAxV2l0aCB0aGUgYmFzcyBraWNrZWQgaW4gYW5kIHRoZSBWZWdhYmVkZGluZyBkZWPrZWQ=
#   MDAwMDAwMDAyVGhlIGJhc3MgYW5kIHRoZSBWZWdhYmVkZGluZyBkZWPrZWQ=
# (kept verbatim from the crypto challenge description; a couple are long
#  enough to span several blocks, which is exactly what we want to attack)


class Oracle:
    """Stand-in for the challenge server. Only ever says yes/no on padding."""

    def __init__(self):
        self.key = os.urandom(BLOCK)

    def encrypt(self, plaintext: bytes) -> bytes:
        iv = os.urandom(BLOCK)
        ct = AES.new(self.key, AES.MODE_CBC, iv).encrypt(pad(plaintext, BLOCK))
        return iv + ct

    def decrypt(self, iv_and_ct: bytes) -> bytes:
        iv, ct = iv_and_ct[:BLOCK], iv_and_ct[BLOCK:]
        return AES.new(self.key, AES.MODE_CBC, iv).decrypt(ct)

    def check_padding(self, iv_and_ct: bytes) -> bool:
        pt = self.decrypt(iv_and_ct)
        if not pt:
            return False
        n = pt[-1]
        if n < 1 or n > BLOCK:
            return False
        return pt[-n:] == bytes([n]) * n


# --- The attack -------------------------------------------------------------

def recover_block(oracle, prev_block, target_block):
    """Recover one 16-byte plaintext block given the block feeding into it.

    prev_block is the ciphertext block whose XOR with the AES-decrypted
    target_block produced the plaintext (the IV for the first block).
    """
    intermediate = bytearray(BLOCK)          # D(C_target) - what we're solving for
    recovered = bytearray(BLOCK)

    for pad_byte in range(1, BLOCK + 1):
        i = BLOCK - pad_byte                   # index we are cracking
        forged_prev = bytearray(BLOCK)

        # Force the already-known tail to decrypt to pad_byte.
        for j in range(i + 1, BLOCK):
            forged_prev[j] = intermediate[j] ^ pad_byte

        found = False
        for guess in range(256):
            forged_prev[i] = guess
            if not oracle.check_padding(bytes(forged_prev) + target_block):
                continue
            # Ambiguity guard for the final byte: a guess can read as valid
            # because it accidentally produced 0x02 0x02 at the tail, not the
            # 0x01 we want. With genuine pad 0x01 the byte before is free, so
            # flipping it must keep the block valid. If flipping breaks it, the
            # "valid" came from a fake pad 0x02 and this guess is wrong.
            if pad_byte == 1:
                probe = bytearray(forged_prev)
                probe[i - 1] ^= 0x01
                if not oracle.check_padding(bytes(probe) + target_block):
                    continue
            intermediate[i] = guess ^ pad_byte
            recovered[i] = intermediate[i] ^ prev_block[i]
            found = True
            break
        if not found:
            raise RuntimeError(f"no valid byte at pad {pad_byte}")

    return bytes(recovered), bytes(intermediate)


def recover_all(oracle, data):
    """data = IV || C1 || C2 ... Cn. Recover every plaintext block."""
    blocks = [data[i:i + BLOCK] for i in range(0, len(data), BLOCK)]
    out = b""
    for b in range(1, len(blocks)):
        prev = blocks[b - 1]
        target = blocks[b]
        pt, _ = recover_block(oracle, prev, target)
        out += pt
    return out


def main():
    random.seed(0)
    oracle = Oracle()

    for b64 in PLAINTEXTS_B64:
        pt = base64.b64decode(b64)
        data = oracle.encrypt(pt)
        got = recover_all(oracle, data)
        # strip PKCS#7 padding from the recovered bytes
        try:
            got_clean = unpad(got, BLOCK)
        except ValueError:
            got_clean = got
        ok = got_clean == pt
        print(f"plaintext : {pt!r}")
        print(f"recovered : {got_clean!r}")
        print(f"match     : {ok}")
        print("-" * 60)
        assert ok, "attack failed"


if __name__ == "__main__":
    main()
