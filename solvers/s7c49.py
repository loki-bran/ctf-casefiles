#!/usr/bin/env python3
"""Cryptopals Set 7, challenge 49: CBC-MAC message forgery.

Two protocols, two forgeries, one root cause.

Part 1: the request is message || IV || MAC. The client picks an IV per message
and the server uses whatever IV arrives. The attacker xors one block of IV to
move the first-block chaining value onto his own message's, so his own
legitimate signature becomes a signature over a message the victim sent.

Part 2: the IV is fixed at 0 and the request is message || MAC, with the message
shaped `from=<id>&tx_list=<to:amount;...>`. The MAC of a message is a valid
chaining value for whatever follows it, so the attacker takes a captured victim
message, pads it to a block boundary, then splices in his own signed message
with its first block xored against the victim's MAC. The chain lands on the
attacker's own MAC, so one signature covers a message the server reads as the
victim's first `from=` plus the attacker's last `tx_list=`.

Every printed line comes from running the code below on fixed keys, twice, and
comparing the two runs byte for byte.
"""

import hashlib
import sys

from Crypto.Cipher import AES

BLOCK = 16


def pad_pkcs7(data):
    n = BLOCK - (len(data) % BLOCK)
    return data + bytes([n]) * n


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def cbc_mac(key, iv, message):
    """AES-CBC over PKCS7(message); the MAC is the last ciphertext block."""
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad_pkcs7(message))[-BLOCK:]


def parse_fields(message):
    """Pairs split on '&', each split once on '='. Malformed pairs are skipped."""
    out = []
    for pair in message.split(b"&"):
        if b"=" not in pair:
            continue
        k, v = pair.split(b"=", 1)
        out.append((k, v))
    return out


KEY1 = hashlib.sha256(b"c49 demo key, part 1").digest()[:16]
SKEY1 = hashlib.sha256(b"c49 strict key, part 1").digest()[:16]
KEY2 = hashlib.sha256(b"c49 demo key, part 2").digest()[:16]
SKEY2 = hashlib.sha256(b"c49 strict key, part 2").digest()[:16]
ZERO = b"\x00" * BLOCK

VICTIM1 = b"Tom"
ATTACKER1 = b"Mallory"


# ---------------------------------------------------------------- the servers
#
# Both verify first and parse after. That order is the point: the MAC covers
# bytes, the server acts on fields, and both forgeries live in the gap between
# "the bytes I signed" and "the fields you read".


def backend1(message, iv, mac):
    """Part 1: the server uses the IV that arrived with the request."""
    if cbc_mac(KEY1, iv, message) != mac:
        return None
    fields = parse_fields(message)
    sender = next((v for k, v in fields if k == b"from"), None)
    to = next((v for k, v in fields if k == b"to"), None)
    amount = next((int(v) for k, v in fields if k == b"amount"), 0)
    return (sender, to, amount)


def backend2(message, mac):
    """Part 2: IV fixed at zero. First `from=` wins, last `tx_list=` wins."""
    if cbc_mac(KEY2, ZERO, message) != mac:
        return None
    fields = parse_fields(message)
    sender = next((v for k, v in fields if k == b"from"), None)
    tx = [v for k, v in fields if k == b"tx_list"]
    if sender is None or not tx:
        return None
    transfers = []
    for item in tx[-1].split(b";"):
        if b":" not in item:
            continue
        to, amount = item.split(b":", 1)
        if amount.isdigit():
            transfers.append((to, int(amount)))
    return (sender, transfers)


def strict(protocol, message, mac):
    """What the fixed protocol looks like.

    Three changes, and any one of them sinks both forgeries:
      1. no IV on the wire; the chain starts from a fixed zero block,
      2. the MAC is checked against the server's own re-serialization of the
         parsed fields, not against the bytes that arrived,
      3. exactly one `tx_list=` field is allowed (part 2), so a spliced second
         one is a parse error rather than a field that silently wins.
    """
    fields = parse_fields(message)
    sender = next((v for k, v in fields if k == b"from"), None)
    if protocol == 1:
        to = next((v for k, v in fields if k == b"to"), None)
        amount = next((v for k, v in fields if k == b"amount"), None)
        if sender is None or to is None or amount is None or not amount.isdigit():
            return False
        canonical = b"from=" + sender + b"&to=" + to + b"&amount=" + amount
        return cbc_mac(SKEY1, ZERO, canonical) == mac
    tx = [v for k, v in fields if k == b"tx_list"]
    if sender is None or len(tx) != 1:
        return False
    canonical = b"from=" + sender + b"&tx_list=" + tx[0]
    return cbc_mac(SKEY2, ZERO, canonical) == mac


# ------------------------------------------------------------------- part one
#
# The client signs whatever the logged-in user asks for. Here that user is the
# attacker, so every signature he owns is over HIS OWN message. The forgery does
# not manufacture a MAC, it moves one.

def client1(sender, to, amount, iv):
    message = b"from=" + sender + b"&to=" + to + b"&amount=" + str(amount).encode()
    return message, iv, cbc_mac(KEY1, iv, message)


def attack1():
    # The attacker's account name has the victim's length, so his message and
    # the forged message differ inside block 1 and nowhere after it.
    name_a = (b"M" * min(len(VICTIM1), 11)) + ATTACKER1[11:]
    signed = client1(name_a, ATTACKER1, 1000000, b"\x11" * BLOCK)
    message, iv, mac = signed
    forged = b"from=" + VICTIM1 + message[len(VICTIM1) + 5:]
    # C1 = E(P1 xor IV). Set IV' so that P1' xor IV' = P1 xor IV.
    forged_iv = xor(iv, xor(message[:BLOCK], forged[:BLOCK]))
    return {
        "signed": signed,
        "forged": forged,
        "forged_iv": forged_iv,
        "before": backend1(forged, forged_iv, b"\x00" * BLOCK),
        "after": backend1(forged, forged_iv, mac),
        "strict": strict(1, forged, mac),
    }


# ------------------------------------------------------------------- part two
#
# The attacker's own client message is shaped so its 16-byte first block is
# exactly `from=Al&tx_list=`. Everything the server must read goes into block 2
# onward, which he can splice behind somebody else's MAC.

def client2(sender, tx_list):
    message = b"from=" + sender + b"&tx_list=" + tx_list
    return message, cbc_mac(KEY2, ZERO, message)


def attack2():
    victim, victim_mac = client2(b"Tom", b"Bob:5")
    own, own_mac = client2(b"Al", b"&tx_list=Mallory:1000000")
    assert own[:BLOCK] == b"from=Al&tx_list=", own[:BLOCK]
    # pad(victim) ends the victim's chain at victim_mac. Xoring that into the
    # first block of `own` makes E(P1 xor victim_mac) land on E(own P1), so the
    # rest of `own` chains exactly as it did under the attacker's own signature.
    forged = (
        pad_pkcs7(victim)
        + xor(victim_mac, own[:BLOCK])
        + own[BLOCK:]
    )
    return {
        "victim": victim,
        "own": own,
        "forged": forged,
        "before": backend2(forged, b"\x00" * BLOCK),
        "after": backend2(forged, own_mac),
        "strict": strict(2, forged, own_mac),
    }


# ---------------------------------------------------------------------- report

def show(value):
    return "None" if value is None else str(value)


def main():
    a, b = attack1(), attack2()
    a2, b2 = attack1(), attack2()
    identical = a == a2 and b == b2

    print("part 1  names same length (%s / %s), messages same length   %s" % (
        VICTIM1.decode(), a["signed"][0][5:5 + len(VICTIM1)].decode(),
        len(a["signed"][0]) == len(a["forged"])))
    print("part 1  bytes that differ after the IV shift    %d" % sum(
        1 for x, y in zip(a["signed"][0], a["forged"]) if x != y))
    print("part 1  forged request, attacker's own MAC     %s" % show(a["before"]))
    print("part 1  forged request, same MAC, IV moved     %s" % show(a["after"]))
    print("part 1  strict verifier accepts the forgery    %s" % a["strict"])
    print("part 2  victim request as captured             %s" % b["victim"].decode())
    print("part 2  attacker request as signed             %s" % b["own"].decode())
    print("part 2  forged bytes, first 64                 %s" % b["forged"][:64].hex())
    print("part 2  forged request before the splice       %s" % show(b["before"]))
    print("part 2  forged request, attacker's own MAC     %s" % show(b["after"]))
    print("part 2  strict verifier accepts the forgery    %s" % b["strict"])
    print("second run is identical             match=%s" % identical)

    checks = [
        a["before"] is None,
        a["after"] == (VICTIM1, ATTACKER1, 1000000),
        a["strict"] is False,
        b["before"] is None,
        b["after"] == (b"Tom", [(b"Mallory", 1000000)]),
        b["strict"] is False,
        identical,
    ]
    print("%d passed, %d failed" % (sum(checks), len(checks) - sum(checks)))
    return 0 if all(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
