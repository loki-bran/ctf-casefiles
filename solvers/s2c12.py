#!/usr/bin/env python3
"""
Cryptopals Set 2, Challenge 12: Byte-at-a-time ECB decryption (Simple)

Attack (reproducible, recovers the secret with no key):
  1. Block size: feed growing inputs, the ciphertext length jumps by 16.
  2. ECB detection: feed 4 identical blocks of input, look for duplicate output blocks.
  3. Byte-at-a-time: shove the unknown byte to the end of a block with (BS-1-i%BS)
     filler bytes, build a dict of that block for all 256 candidate bytes, match,
     append, repeat. Stops when the oracle output stops discriminating (padding).
"""
import base64, os
from Crypto.Cipher import AES

BS = 16
UNKNOWN_B64 = (
    "Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg"
    "aGFpciBjYW4gYmxvdwpUaGUgZ2ltdW1pbmcgd29ybGQgb2YgZnVzaW9uLCB5b3Ug"
    "Y2FuIGJsb3cgbXkgbWluZApZb3UgY2FuIG1ha2UgYSBmYWl0aCBleHBsb2l0"
)

# The challenge-provided oracle. We own this target; fixed random key per run.
_KEY = os.urandom(16)
_UNKNOWN = base64.b64decode(UNKNOWN_B64)


def oracle(plain: bytes) -> bytes:
    data = plain + _UNKNOWN
    pad = BS - (len(data) % BS)
    data += bytes([pad]) * pad
    return AES.new(_KEY, AES.MODE_ECB).encrypt(data)


def find_blocksize_and_len() -> tuple[int, int]:
    """Return (blocksize, secret_length).

    oracle("") pads to f(0)=16*(floor(L/16)+1). f first grows when n+L crosses
    the next multiple of 16, i.e. at n = 16*(floor(L/16)+1) - L = f(0) - L.
    So L = f(0) - n_jump and blocksize = the growth jump.
    """
    base = len(oracle(b""))
    prev = base
    for n in range(1, 65):
        cur = len(oracle(b"A" * n))
        if cur > prev:
            return cur - prev, base - n
        prev = cur
    raise RuntimeError("blocksize not found")


def is_ecb() -> bool:
    ct = oracle(b"A" * (BS * 4))
    blocks = [ct[i:i + BS] for i in range(0, len(ct), BS)]
    return len(blocks) != len(set(blocks))


def break_ecb() -> bytes:
    blocksize, secret_len = find_blocksize_and_len()
    if not is_ecb():
        raise RuntimeError("oracle is not ECB")
    recovered = b""
    for i in range(secret_len):
        prefix = b"A" * (blocksize - 1 - (i % blocksize))
        block_ix = i // blocksize
        start = block_ix * blocksize
        target = oracle(prefix)[start:start + blocksize]
        guess_base = prefix + recovered[:i]
        match = None
        for b in range(256):
            blk = oracle(guess_base + bytes([b]))[start:start + blocksize]
            if blk == target:
                if match is not None:      # ambiguous -> padding block
                    match = None
                    break
                match = b
        if match is None:
            break
        recovered += bytes([match])
    return recovered


if __name__ == "__main__":
    bs, got_len = find_blocksize_and_len()
    print("block size :", bs)
    print("ECB mode   :", is_ecb())
    print("secret len (attack):", got_len)
    print("secret len (truth) :", len(_UNKNOWN))
    got = break_ecb()
    print("recovered  :", len(got), "bytes")
    print("exact match:", got == _UNKNOWN)
    print("---")
    print(got.decode(errors="replace"))
