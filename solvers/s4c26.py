#!/usr/bin/env python3
"""Cryptopals Set 4 #26: CTR bitflipping.

The server encrypts  prefix + quote(userdata) + suffix  under a fixed AES-CTR
key and nonce. quote() removes ';' and '=' so you cannot simply type the
forbidden string. CTR has no integrity check, so a flip in the ciphertext is
the same flip in the plaintext: know the keystream bytes at the positions you
care about and the sanitizer stops mattering.
"""
from Crypto.Cipher import AES
from Crypto.Util import Counter

KEY = bytes.fromhex("9a1d4f7c3b2e8d6051fa9c4e77b3d012")
NONCE = 0x2b7e151628aed2a6
PREFIX = b"comment1=cooking%20MCs;userdata="
SUFFIX = b";comment2=%20like%20a%20pound%20of%20bacon"
TARGET = b";admin=true"


def ctr(key, nonce, data, start=0):
    c = AES.new(key, AES.MODE_CTR,
                counter=Counter.new(128, initial_value=(nonce << 64) | start))
    return c.encrypt(data)


def quote(s):
    return s.replace(b";", b"").replace(b"=", b"")


class Server:
    def __init__(self, key=KEY, nonce=NONCE):
        self.key, self.nonce = key, nonce

    def encrypt(self, userdata):
        pt = PREFIX + quote(userdata) + SUFFIX
        return ctr(self.key, self.nonce, pt)

    def decrypt(self, ct):
        return ctr(self.key, self.nonce, ct)


def main():
    srv = Server()
    pad = b"A" * len(TARGET)
    ct = srv.encrypt(pad)
    print("prefix len :", len(PREFIX))
    print("userdata   :", pad.decode())
    print("ct bytes   :", len(ct))

    # The plaintext we actually sent is fully known, so ct XOR pt is the
    # keystream. No guessing, no cribs.
    known = PREFIX + pad + SUFFIX
    ks = bytes(a ^ b for a, b in zip(ct, known))
    off = len(PREFIX)
    forged = bytearray(ct)
    for i, ch in enumerate(TARGET):
        forged[off + i] ^= pad[i] ^ ch
    forced = bytes(forged)
    pt = srv.decrypt(forced)
    print("forged pt  :", pt)
    print("forged at offset:", off)
    print("quote strips ';' and '=': ", quote(TARGET) == b"admintrue")
    print("contains target: ", TARGET in pt)

    # Control 1: one extra bit flipped in the suffix, far from the edited
    # bytes. The target must survive, so the hit comes from the edit and not
    # from where the block boundary happened to land.
    noise = bytearray(forced)
    noise[off + len(TARGET) + 2] ^= 0x01
    print("control noise:  ", TARGET in srv.decrypt(bytes(noise)))
    # Control 2: flip a bit inside the target itself. It must vanish.
    broken = bytearray(forced)
    broken[off] ^= 0x01
    print("control damage: ", TARGET in srv.decrypt(bytes(broken)))

    # And the honest route: typing the string gets it stripped.
    print("sanitized  :", srv.decrypt(srv.encrypt(TARGET)))


if __name__ == "__main__":
    main()
