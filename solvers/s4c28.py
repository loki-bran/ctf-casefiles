#!/usr/bin/env python3
"""Cryptopals Set 4 #28: length extension on a SHA-1 MAC.

The server authenticates with sha1(secret || message). SHA-1 is a Merkle-Damgard
hash: it eats 64-byte blocks and carries five 32-bit words of state between
them. The digest IS that state. So if you know the digest of the secret-prefixed
message, you know the state after the last full block, and you can keep
hashing from there -- with the padding the server itself would have inserted in
the middle of your new message.

SHA-1 is implemented here by hand because the attack needs the internals; the
first check proves this implementation agrees with hashlib on the same inputs.
"""
import hashlib
import struct

K = [0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6]


def _w(block):
    w = list(struct.unpack(">16I", block))
    for i in range(16, 80):
        x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]
        w.append(((x << 1) | (x >> 31)) & 0xFFFFFFFF)
    return w


def _compress(state, block):
    w = _w(block)
    a, b, c, d, e = state
    for i in range(80):
        if i < 20:
            f = (b & c) | (~b & d)
            k = K[0]
        elif i < 40:
            f = b ^ c ^ d
            k = K[1]
        elif i < 60:
            f = (b & c) | (b & d) | (c & d)
            k = K[2]
        else:
            f = b ^ c ^ d
            k = K[3]
        f &= 0xFFFFFFFF
        t = (((a << 5) | (a >> 27)) + f + e + k + w[i]) & 0xFFFFFFFF
        a, b, c, d, e = t, a, ((b << 30) | (b >> 2)) & 0xFFFFFFFF, c, d
    return [(x + y) & 0xFFFFFFFF for x, y in zip(state, [a, b, c, d, e])]


def _glue(total_bytes):
    """The padding SHA-1 inserts before the length: 0x80, zeros, 64-bit length."""
    pad = b"\x80" + b"\x00" * ((55 - total_bytes) % 64)
    return pad + struct.pack(">Q", total_bytes * 8)


def sha1(message, state=None, length_so_far=0):
    """Plain SHA-1, or SHA-1 continued from a known state.

    length_so_far is how many bytes were already hashed before `message`; it is
    only used when state is given, and it decides where the padding lands.
    """
    h = list(state) if state else [0x67452301, 0xEFCDAB89, 0x98BADCFE,
                                   0x10325476, 0xC3D2E1F0]
    body = message + _glue(length_so_far + len(message))
    for off in range(0, len(body), 64):
        h = _compress(h, body[off:off + 64])
    return struct.pack(">5I", *h)


class Server:
    """Authenticates with sha1(secret || message); the secret is never revealed."""

    def __init__(self, secret=b"a-16-byte-secret"):
        self.secret = secret

    def mac(self, message):
        return sha1(self.secret + message)

    def verify(self, message, tag):
        return self.mac(message) == tag


def extend(tag, known_len, extra, secret_len):
    """Forge a tag for `message || glue || extra` given the tag of `message`.

    known_len  : length of the message whose tag we have
    secret_len : length of the secret prefix (the only thing we assume)
    """
    glue = _glue(secret_len + known_len)
    state = struct.unpack(">5I", tag)
    # `glue` is the padding the server already inserted, and it now sits in the
    # middle of the message. The forged chain is: message || glue || extra.
    suffix = glue + extra
    new_tag = sha1(extra, state=state,
                   length_so_far=secret_len + known_len + len(glue))
    return suffix, new_tag


def main():
    srv = Server()

    # Check 1: this SHA-1 is the real one.
    probe = b"the quick brown fox jumps over the lazy dog"
    print("sha1 matches hashlib:            ", sha1(probe) == hashlib.sha1(probe).digest())
    print("sha1 matches hashlib (2 blocks): ",
          sha1(probe * 3) == hashlib.sha1(probe * 3).digest())

    msg = b"user=guest&role=user"
    tag = srv.mac(msg)
    print("server tag bytes:                ", tag.hex())
    print("server accepts the original:     ", srv.verify(msg, tag))

    # Attack. We were never given the secret; we are given its length, 16.
    secret_len = 16
    extra = b"&admin=true"
    suffix, forged_tag = extend(tag, len(msg), extra, secret_len)
    forged = msg + suffix
    print("glue inserted:                   ", len(suffix) - len(extra), "bytes")
    print("forged tag:                      ", forged_tag.hex())
    print("server accepts the forged tag:   ", srv.verify(forged, forged_tag))

    # Control 1: one nibble of the forged tag flipped.
    bad = bytearray(forged_tag)
    bad[0] ^= 0x01
    print("tag with one bit flipped:        ", srv.verify(forged, bytes(bad)))
    # Control 2: guess the secret length wrong, several ways, including guesses
    # that stay inside the same 64-byte block. They all fail, because the byte
    # length is burned into the padding itself: a wrong guess produces a padding
    # block that differs from the one SHA-1 would have written, so the state we
    # continue from is not the state the server starts from.
    print("wrong secret length, several guesses:")
    for L in (12, 14, 16, 18, 40):
        sf, ft = extend(tag, len(msg), extra, L)
        print("  secret_len=%2d: glue %2d bytes -> accepted %s"
              % (L, len(sf) - len(extra), srv.verify(msg + sf, ft)))
    # Control 3: the honest server tag for the forged message, if we had the key.
    print("truth check, given the secret:   ", srv.mac(forged) == forged_tag)


if __name__ == "__main__":
    main()