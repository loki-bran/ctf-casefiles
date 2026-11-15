#!/usr/bin/env python3
"""Cryptopals Set 3 Challenge 18: Implement CTR, the stream cipher mode.

CTR = AES(key, nonce||counter) XOR plaintext.
  nonce:   8 bytes little-endian
  counter: 8 bytes little-endian block count (byte offset / 16)
No padding: just stop XORing when the data runs out.
"""
import base64
from Crypto.Cipher import AES

CIPHERTEXT_B64 = (
    b"L77na/nrFsKvynd6HzOoG7GHTLXsTVu9qvY/2syLXzhPweyyMTJULu/6/kXX0KSvoOLSFQ=="
)
KEY = b"YELLOW SUBMARINE"


def ctr_crypt(data: bytes, key: bytes, nonce: int = 0) -> bytes:
    """Encrypt or decrypt in CTR mode (identical operation)."""
    aes = AES.new(key, AES.MODE_ECB)
    out = bytearray()
    for block_index, start in enumerate(range(0, len(data), 16)):
        counter_block = nonce.to_bytes(8, "little") + block_index.to_bytes(8, "little")
        keystream = aes.encrypt(counter_block)
        chunk = data[start:start + 16]
        out.extend(b ^ k for b, k in zip(chunk, keystream))
    return bytes(out)


def main() -> None:
    ct = base64.b64decode(CIPHERTEXT_B64)
    pt = ctr_crypt(ct, KEY, nonce=0)
    print("ciphertext :", ct.hex())
    print("plaintext  :", pt.decode("ascii", "replace"))

    # Round-trip proof: re-encrypting the plaintext must give the same bytes.
    rt = ctr_crypt(pt, KEY, nonce=0)
    assert rt == ct, "round-trip mismatch"
    print("round-trip : identical (%d/%d bytes)" % (len(rt), len(ct)))

    # Extra: arbitrary data round-trips too (no padding needed, non-block length).
    msg = b"stream ciphers don't wait for the block to fill up"
    assert ctr_crypt(ctr_crypt(msg, KEY, nonce=7), KEY, nonce=7) == msg
    print("extra      : %d-byte non-aligned message round-trips under nonce=7" % len(msg))


if __name__ == "__main__":
    main()
