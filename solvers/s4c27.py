#!/usr/bin/env python3
"""Cryptopals Set 4 #27: recover the key when CBC is used with IV = key.

The server encrypts with AES-CBC and sets the IV to the key, so the same 16
bytes are both the first block's mask and the thing you want. On the way back
in it decrypts, and if the result is not printable ASCII it reports the error
*with the decrypted buffer in it* -- which is what a server does when it logs
the bytes it failed on.

The attack is three blocks. Take a ciphertext C1|C2|C3, keep C1, zero the
middle, and put C1 back at the end:

    C1 | 0000..0000 | C1

Under CBC each block decrypts as D(C) XOR previous-block, so

    P1' = D(C1) XOR KEY      = P1        (the block the server did encrypt)
    P2' = D(0)  XOR C1       = garbage, which is what trips the dump
    P3' = D(C1) XOR 0        = D(C1)     (no mask at all)

KEY = P1' XOR P3'. Nothing is guessed, and the attacker never has to know a
plaintext before the break.

The check order is the precondition, not a footnote: this server dumps the
buffer before it decides the padding was bad. A server that checks padding
first leaks nothing on the same bytes, and that is the control line.
"""
import hashlib

from Crypto.Cipher import AES

BS = 16

# Pinned so every machine prints the same bytes. Where the key came from is
# stated rather than hidden: the first 16 bytes of a hash of a phrase.
KEY = hashlib.sha256(b"cryptopals 27 pinned key").digest()[:BS]

PLAINTEXT = b"secret plan: raid the pantry at 0300. bring crowbar and rope."
OTHER = b"a different message, to prove the key is the key and not a fit."


def pad(m):
    n = BS - len(m) % BS
    return m + bytes([n]) * n


class Dumped(Exception):
    """The server's failed-decrypt path, carrying the buffer it logged."""

    def __init__(self, reason, buffer):
        super().__init__(reason)
        self.reason = reason
        self.buffer = buffer


class Server:
    def __init__(self, key, padding_first=False):
        self.key = key
        self.padding_first = padding_first

    def encrypt(self, plaintext):
        return AES.new(self.key, AES.MODE_CBC, iv=self.key).encrypt(pad(plaintext))

    def decrypt(self, ciphertext):
        """IV = key. Returns the plaintext, or raises Dumped with the buffer.

        The bug this models is the order of the two checks. The server looks at
        the buffer it just decrypted and dumps it when the bytes are not
        printable, before it decides whether the padding was any good.
        padding_first=True is the same server with the checks the other way
        round; the attack dies there, and that is worth seeing.
        """
        raw = AES.new(self.key, AES.MODE_CBC, iv=self.key).decrypt(ciphertext)
        pad_len = raw[-1]
        pad_ok = 1 <= pad_len <= BS and raw[-pad_len:] == bytes([pad_len]) * pad_len
        if self.padding_first and not pad_ok:
            raise Dumped("invalid padding", b"")
        body = raw[:-pad_len] if pad_ok else raw
        if not all(32 <= b < 127 for b in body):
            raise Dumped("not ASCII", body)
        if not pad_ok:
            raise Dumped("invalid padding", b"")
        return body


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def attempt(server, ciphertext):
    """(reason, what came back): the plaintext on success, the buffer on failure."""
    try:
        return ("ok", server.decrypt(ciphertext))
    except Dumped as d:
        return (d.reason, d.buffer)


def main():
    fails = 0
    server = Server(KEY)
    ct = server.encrypt(PLAINTEXT)
    c1, c2 = ct[:BS], ct[BS:2 * BS]

    print(f"server key (pinned, sha256 of a phrase) {KEY.hex()}")
    print(f"plaintext  {len(PLAINTEXT)} bytes -> {len(ct)//BS} blocks")
    print(f"ciphertext {ct.hex()}")

    ok = server.decrypt(ct) == PLAINTEXT
    fails += not ok
    print(f"honest decrypt round-trips       {ok}")

    # The wrong move first, because it is the obvious one: duplicate C1 but
    # leave the middle block alone. It also dumps a buffer, and XORing the
    # first block against the last gives 16 bytes that look like a key. They
    # are not the key. That is why the checks below are in the output.
    wrong_ct = c1 + c2 + c1
    reason, buf = attempt(server, wrong_ct)
    wrong_key = xor(buf[:BS], buf[2 * BS:3 * BS]) if buf else b""
    wrong_works = bool(wrong_key) and (
        Server(wrong_key).encrypt(PLAINTEXT) == ct
    )
    fails += not buf or wrong_works
    print(f"wrong move, keep block 2          {reason}, leaks {len(buf or b'')} bytes")
    print(f"  first XOR last suggests key {wrong_key.hex()}")
    print(f"  that key re-encrypts the plaintext to the same ciphertext  {wrong_works}")

    # The attack: zero the middle block, so the last block has no mask.
    attack_ct = c1 + bytes(BS) + c1
    reason, buf = attempt(server, attack_ct)
    if not buf or len(buf) < 3 * BS:
        print("attack leaked nothing usable, stopping")
        return 1
    p1p, p3p = buf[:BS], buf[2 * BS:3 * BS]
    recovered = xor(p1p, p3p)
    match = recovered == KEY
    fails += not match
    print(f"attack, middle block zeroed       {reason}, leaks {len(buf)} bytes")
    print(f"  P1' {p1p.hex()}")
    print(f"  P3' {p3p.hex()}")
    print(f"  recovered key {recovered.hex()}")
    print(f"  recovered key == server key     {match}")

    # Three checks that it is the key, not a coincidence: the same message
    # gives the same bytes, a different message also gives the same bytes, and
    # the original ciphertext reads back.
    reenc = Server(recovered).encrypt(PLAINTEXT) == ct
    fails += not reenc
    print(f"  re-encrypt the same message     {reenc}")
    other = Server(recovered).encrypt(OTHER) == server.encrypt(OTHER)
    fails += not other
    print(f"  encrypt a different message     {other}")
    reread_reason, reread_pt = attempt(Server(recovered), ct)
    reread = reread_reason == "ok" and reread_pt == PLAINTEXT
    fails += not reread
    print(f"  decrypt the real ciphertext     {reread}")

    # The precondition: the same tampered bytes against a server that checks
    # padding before it reports anything.
    strict_reason, strict_buf = attempt(Server(KEY, padding_first=True), attack_ct)
    strict_leak = len(strict_buf or b"")
    fails += strict_leak != 0
    print(f"control, padding checked first    {strict_reason}, leaks {strict_leak} bytes")

    print(f"{9 - fails} passed, {fails} failed")
    return fails


if __name__ == "__main__":
    raise SystemExit(1 if main() else 0)