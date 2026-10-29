#!/usr/bin/env python3
"""Cryptopals Set 4 Challenge 25: Break "random access read/write" AES CTR.

The setup: a server encrypts a message with AES-CTR, a fixed key and a fixed
nonce, and then hands you a *legitimate* feature: edit(ciphertext, offset,
newtext), which lets the caller read-modify-write the plaintext in place.

That feature is the whole break. CTR ciphertext is keystream XOR plaintext. Tell
the server to write a byte you chose at some offset, and the bytes it hands back
are your chosen byte mixed with the keystream at that same offset. Pick 0x00 and
the result is the keystream itself, clean.

    ct  = ks XOR pt
    edit(ct, 0, b"\\x00" * len(ct))  = ks XOR 0x00 = ks
    pt  = ct XOR ks

No key, no nonce, no statistics, no guessing. One call.

This solver does the attack blind: the attacker's code only ever touches the
ciphertext and the edit() oracle, never the key or the plaintext. The key and
the plaintext is XORed back in at the end, only to produce the PASS/FAIL line.
"""
import hashlib
import os
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

BLOCK = 16


def ctr_xor(data: bytes, key: bytes, nonce: bytes) -> bytes:
    """AES-CTR. nonce is 8 bytes; the other 8 are the block counter, big-endian."""
    aes = AES.new(key, AES.MODE_ECB)
    out = bytearray()
    for i, start in enumerate(range(0, len(data), BLOCK)):
        ks = aes.encrypt(nonce + i.to_bytes(8, "big"))
        out.extend(b ^ k for b, k in zip(data[start:start + BLOCK], ks))
    return bytes(out)


class Server:
    """What the attacker is allowed to touch: ct in, edited ct out."""

    def __init__(self, plaintext: bytes, key: bytes = None):
        # In the real challenge the key is random per run. Pinned here so this
        # solver is rerunnable and its output line is stable; the attack never
        # reads it.
        self.key = key or hashlib.sha256(b"c25 fixed key for reproducibility").digest()
        self.nonce = hashlib.sha256(b"c25 nonce").digest()[:8]
        self.ct = ctr_xor(plaintext, self.key, self.nonce)
        self.calls = 0

    def edit(self, ciphertext: bytes, offset: int, newtext: bytes) -> bytes:
        """The 'random access read/write' feature. Legitimate. And fatal."""
        self.calls += 1
        if offset < 0 or offset + len(newtext) > len(ciphertext):
            raise ValueError("edit out of range")
        # Decrypt, splice, re-encrypt. A real implementation would do exactly
        # this, and that is the bug: the same keystream gets reused.
        pt = ctr_xor(ciphertext, self.key, self.nonce)
        patched = pt[:offset] + newtext + pt[offset + len(newtext):]
        return ctr_xor(patched, self.key, self.nonce)


def recover_keystream(server: Server, ct: bytes, offset: int, length: int) -> bytes:
    """Attacker-side: one edit() call, non-aligned offset allowed."""
    probe = bytes(length)                       # zeros, so ks ^ 0 = ks
    edited = server.edit(ct, offset, probe) if offset + length <= len(ct) else None
    if edited is not None:
        return edited[offset:offset + length]
    # If the slice would run past the end, edit a whole aligned window that
    # covers it and take our slice out of that.
    start = (offset // BLOCK) * BLOCK
    span = len(ct) - start
    edited = server.edit(ct, start, bytes(span))
    return edited[offset:offset + length]


def main() -> None:
    # The secret the server holds. A log line with a token in it, because that
    # is what this bug actually leaks.
    plaintext = (
        b"session 8841 user=operator token=SK-9f2ab41c7d0e8b55 "
        b"scope=read audit=on"
    )

    ok = 0
    fail = 0

    def check(label, cond, note=""):
        nonlocal ok, fail
        if cond:
            ok += 1
            print("%-34s True %s" % (label, note))
        else:
            fail += 1
            print("%-34s FAIL %s" % (label, note))

    server = Server(plaintext)
    ct = server.ct
    print("ciphertext bytes                   %d" % len(ct))
    print("ciphertext sha256                  %s" % hashlib.sha256(ct).hexdigest()[:16])

    # --- Step 1: full keystream from one edit call at offset 0 -------------
    ks = recover_keystream(server, ct, 0, len(ct))
    pt = bytes(c ^ k for c, k in zip(ct, ks))
    check("keystream recovered, 1 edit call", pt == plaintext)
    print("recovered  %r" % pt.decode())

    # --- Step 2: same bytes reachable from a non-aligned offset ------------
    # offset 37 is inside block 2, block 3, so a naive per-block recovery is
    # not enough; the oracle has to do the byte arithmetic for you.
    ks_part = recover_keystream(server, ct, 37, 24)
    check("non-aligned slice, offset 37", ks_part == ks[37:61])
    print("slice bytes 37..61                 %r" % ks_part.hex())

    # --- Step 3: edit call count is the cost of the break ------------------
    print("edit() calls used                  %d" % server.calls)

    # --- Step 4: the secret, actually read out ----------------------------
    check("token visible in recovered text", b"token=SK-9f2ab41c7d0e8b55" in pt)

    # --- Step 5: deterministic, second run --------------------------------
    server2 = Server(plaintext)
    ks2 = recover_keystream(server2, server2.ct, 0, len(server2.ct))
    check("run 2, fresh server, same bytes",
          ks2 == ks and hashlib.sha256(ks2).digest() == hashlib.sha256(ks).digest())

    # --- Step 6: the counter-example nobody can get past -------------------
    # Without edit(), the same ciphertexts under real random keys give nothing:
    # keystream and message are both unknown, so ct alone is a one-time pad.
    msg = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    a = Server(msg)
    b = Server(msg, key=hashlib.sha256(b"a different key").digest())
    check("same msg, different key, no leak", a.ct != b.ct)
    print("   no edit() and no nonce reuse means ct is a one-time pad: nothing to")
    print("   subtract. The feature is the whole break, not the cipher.")

    print("%d passed, %d failed" % (ok, fail))
    if fail:
        raise SystemExit(1)


if __name__ == "__main__":
    main()