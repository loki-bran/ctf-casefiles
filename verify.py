#!/usr/bin/env python3
"""Run every solver in this repo and check it against the published result lines.

    python3 verify.py            # from the repo root
    python3 verify.py s1c6 c21   # just some cases, by name fragment
    python3 verify.py --receipt  # same run, plus one line to send back to me

Exit 0: every case that ran matched. Exit 1: something drifted, or a
dependency is missing. The point of this file is that you do not have to trust
the case files. Run it and see whether they hold.

Nothing here is tuned. Each expected string is copied from the matching
`## Reproduce this` block in casefiles/, which was itself copied from a run,
not from memory. And the two are compared on every run: if a case file stops
publishing a line this file checks, that case FAILS as a docs drift even when
the solver prints the right thing. Either side moving turns the run red.
"""

import hashlib
import os
import re
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))

SKIP_HINT = {"pycryptodome": "pip install pycryptodome", "gcc": "apt-get install gcc"}


def build_id():
    """Which build you are running, and which channel told you so.

    Returns (build, src). src is not decoration: Dylan cold-ran the tarball and a
    plain clone at the same commit and got the identical build string, so a
    receipt could not say whether the code came out of the archive or out of a
    working tree. Same commit, same numbers, different provenance, and no way to
    tell them apart afterwards. BUILD is only filled by `git archive`, so the
    channel that answered is itself the provenance.

    Added because I once attached the right numbers to the wrong source file and
    a reader had no way to tell which version he had actually run. A result that
    cannot name its own build is only half a receipt.
    """
    try:
        with open(os.path.join(ROOT, "BUILD")) as fh:
            tag = fh.read().strip()
        if tag and not tag.startswith("$Format"):
            return tag, "archive"
    except OSError:
        pass
    # Fallback, added after Dylan cold-ran a plain clone at 30fc1ef and got
    # "build: working tree": BUILD is only filled by git archive, so a checkout
    # that can name its own commit was printing that it couldn't. git is right
    # there in the same directory.
    try:
        head = subprocess.run(
            ["git", "-C", ROOT, "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=10,
        )
        if head.returncode == 0:
            sha = head.stdout.strip()
            dirt = subprocess.run(
                ["git", "-C", ROOT, "status", "--porcelain"],
                capture_output=True, text=True, timeout=10,
            )
            return sha + ("+dirty" if dirt.stdout.strip() else ""), "git"
    except Exception:
        pass
    return "working tree", "unknown"

# Counting declarations. Each case's expected-repeat-counts field names a pattern
# its own case file must publish exactly n times (doc cases) or its solver must
# print exactly n times (run cases), so "seven check lines" is a claim a reader
# can count instead of trust. Every case carrying one is the current milestone;
# until the last one lands, the counts line prints but does not fail the run,
# because a gate that goes red on a known, named queue teaches people to skip
# red. Flipped on 2026-12-21 at 41 with, 0 without: from here a case added
# without a declaration fails the run, and that red is the point. Whether the
# gate can go red at all is not a claim, it is controls/counts_gate_can_fail.py:
# it runs main() twice, once with every case declaring and once with one
# unselected case's declaration emptied, and prints the exit code of each.
COUNTS_GATE = True

# name, argv, expected substrings, expected repeat counts, dependency, data files
# Every data file a solver opens must be listed here. A cold runner has none of
# my working directories, so a path that only exists on my machine is a silent
# FAIL on theirs -- which is exactly the thing this file exists to catch.
CASES = [
    (
        "S1C6 repeating-key XOR",
        ["solvers/s1c6.py"],
        ["ks 29 key b'Terminator X: Bring the noise' printable 1.0"],
        {"ks 29 key b'Terminator X: Bring the noise' printable 1.0": 1},
        None,
        ["data/6.txt"],
    ),
    (
        "S2C12 ECB byte-at-a-time",
        ["solvers/s2c12.py"],
        [
            "secret len (truth) : 138",
            "recovered  : 138 bytes",
            "exact match: True",
        ],
        {'secret len (truth) : 138': 1, 'recovered  : 138 bytes': 1, 'exact match: True': 1},
        "Crypto",
        [],
    ),
    (
        "S3C17 CBC padding oracle",
        ["solvers/s3c17.py"],
        [
            "plaintext : b'000000Now that the party is jumping'",
            "plaintext : b'000000001With the bass kicked in and the Vegabedding dec\\xebed'",
            "plaintext : b'000000002The bass and the Vegabedding dec\\xebed'",
        ],
        {"plaintext : b'000000Now that the party is jumping'": 1, "plaintext : b'000000001With the bass kicked in and the Vegabedding dec\\xebed'": 1, "plaintext : b'000000002The bass and the Vegabedding dec\\xebed'": 1},
        "Crypto",
        [],
    ),
    (
        "S3C18 CTR implemented",
        ["solvers/s3c18.py"],
        [
            "round-trip : identical (52/52 bytes)",
            "extra      : 50-byte non-aligned message round-trips under nonce=7",
        ],
        {'round-trip : identical': 1, 'ciphertext : 2fbee76b': 1},
        "Crypto",
    ),
    (
        "S3C19 fixed-nonce CTR",
        ["solvers/s3c19.py"],
        [
            "run 1: 37/40 byte-exact, all readable=True",
            "run 2: 37/40 byte-exact, all readable=True",
            "DETERMINISTIC: 37/40 byte-exact on both fresh keys; every line readable.",
        ],
        {'A terrible beauty is born.': 2, ' | I have passed with a nod of the hia': 1},
        "Crypto",
        ["data/words10k.txt", "data/words_alpha.txt"],
    ),
    (
        "S3C20 fixed-nonce CTR, real data",
        ["solvers/s3c20.py", "data/20.txt"],
        ["lines exact 0/60   chars 5015/5089 (98.55%)"],
        {'[+] ': 3, '[=] ': 5},
        "Crypto",
        [
            "data/20.txt",
            "data/corpus/pg1342.txt",
            "data/corpus/pg1661.txt",
            "data/corpus/pg1727.txt",
        ],
    ),
    (
        "S3C21 MT19937",
        ["solvers/mt19937.py"],
        [
            "first5 [3499211612, 581869302, 3890346734, 3586334585, 545404204] match True",
            "10000th 4123659995 match True",
            "array-seeded first5 [1067595299, 955945823, 477289528, 4107218783, 4228976476] match True",
            "untemper(temper(x)) == x for 2000 words: True",
            "state recovery predicts next 10: True",
            "offset-window clone, 200000 outputs at offsets 1,2,3,4,7: all identical True",
        ],
        {'first5 [3499211612, 581869302, 3890346734, 3586334585, 545404204] match True': 1, '10000th 4123659995 match True': 1, 'array-seeded first5 [1067595299, 955945823, 477289528, 4107218783, 4228976476] match True': 1, 'untemper(temper(x)) == x for 2000 words: True': 1, 'state recovery predicts next 10: True': 1, 'offset-window clone, 200000 outputs at offsets 1,2,3,4,7: all identical True': 1},
        None,
        [],
    ),
    (
        "S3C22 MT19937 timestamp seed",
        ["solvers/s3c22.py"],
        [
            "seed recovered                 match=True",
            "predicts next 11               match=True",
            "predicts after 100 skips       match=True",
            "outside window finds none      match=True",
            "window 7201 seeds",
            "4 passed, 0 failed",
        ],
        {'match=True': 4},  # counts
        None,
        [],
    ),
    (
        "S3C23 clone MT19937 from output",
        ["solvers/s3c23.py"],
        [
            "observed words              624",
            "clone == target, next 1000  match=True",
            "predicted[0] 1733174375  actual[0] 1733174375",
            "overall word 625, predicted[0] match=True",
            "second twist, predicted[624] match=True",
            "second run, seed 1          match=True",
        ],
        {'match=True': 4},  # counts
        None,
        [],
    ),
    (
        "S3C24 MT19937 stream cipher",
        ["solvers/s3c24.py"],
        [
            "stream round-trip 43 bytes       match=True",
            "run 1 seed recovered             match=True",
            "run 2 seed recovered             match=True",
            "outside 16-bit space finds none  match=True",
            "timestamp seed recovered         match=True",
            "predicts a later reset token     match=True",
            "one 65536-seed pass, 3 ciphertexts   timestamp window 3601 seeds",
            "10 passed, 0 failed",
        ],
        {'match=True': 10},  # counts
        None,
        [],
    ),
   (
        "S3C25 MT19937 with the low bit cut",
        ["solvers/s3c25.py"],
        [
            "fit 1200: rank 19891  next 400 after the fit: 371/400 match (29 wrong, last one 45 positions in)",
            "fit 1300: rank 19937  next 400 after the fit: 400/400 match",
            "next5: [1476685052, 1194447297, 861742281, 1440793305, 1696716001]  (right 5/5)",
        ],
        {'fit 1200: rank 19891  next 400 after the fit: 371/400 match (29 wrong, last one 45 positions in)': 1, 'fit 1300: rank 19937  next 400 after the fit: 400/400 match': 1, 'next5: [1476685052, 1194447297, 861742281, 1440793305, 1696716001]  (right 5/5)': 1},
        None,
        [],
    ),
   (
        "S4C25 CTR edit oracle",
        ["solvers/s4c25.py"],
        [
            "keystream recovered, 1 edit call   True",
            "non-aligned slice, offset 37       True",
            "edit() calls used                  2",
            "same msg, different key, no leak   True",
            "5 passed, 0 failed",
        ],
        {'keystream recovered, 1 edit call   True': 1, 'non-aligned slice, offset 37       True': 1, 'edit() calls used                  2': 1, 'same msg, different key, no leak   True': 1, '5 passed, 0 failed': 1},
        "Crypto",
        [],
    ),
   (
        "S4C26 CTR bitflipping",
        ["solvers/s4c26.py"],
        [
            "contains target:  True",
            "control noise:   True",
            "control damage:  False",
            "quote strips ';' and '=':  True",
        ],
        {'contains target:  True': 1, 'control noise:   True': 1, 'control damage:  False': 1, "quote strips ';' and '=':  True": 1},
        "Crypto",
        [],
    ),
   (
        "S4C27 CBC with IV = key",
        ["solvers/s4c27.py"],
        [
            "honest decrypt round-trips",
            "wrong move, keep block 2",
            "suggests key 7f19de7eeaeadba5536e811d4a22cc44",
            "that key re-encrypts the plaintext to the same ciphertext  False",
            "attack, middle block zeroed",
            "recovered key 80757f64a9dbf6e58cc51267c5ccd12e",
            "recovered key == server key",
            "encrypt a different message",
            "control, padding checked first",
            "9 passed, 0 failed",
        ],
        {
            "honest decrypt round-trips       True": 1,
            "that key re-encrypts the plaintext to the same ciphertext  False": 1,
            "recovered key == server key     True": 1,
            "control, padding checked first    invalid padding, leaks 0 bytes": 1,
            "9 passed, 0 failed": 1,
        },
        "Crypto",
        [],
    ),
   (
        "S4C28 SHA-1 length extension",
        ["solvers/s4c28.py"],
        [
            "sha1 matches hashlib:             True",
            "sha1 matches hashlib (2 blocks):  True",
            "server accepts the forged tag:    True",
            "tag with one bit flipped:         False",
            "wrong secret length, several guesses:",
            "  secret_len=12: glue 32 bytes -> accepted False",
            "  secret_len=14: glue 30 bytes -> accepted False",
            "  secret_len=16: glue 28 bytes -> accepted True",
            "  secret_len=18: glue 26 bytes -> accepted False",
            "  secret_len=40: glue 68 bytes -> accepted False",
            "truth check, given the secret:    True",
        ],
        {
            "sha1 matches hashlib:             True": 1,
            "sha1 matches hashlib (2 blocks):  True": 1,
            "server accepts the forged tag:    True": 1,
            "tag with one bit flipped:         False": 1,
            "truth check, given the secret:    True": 1,
            "secret_len=16: glue 28 bytes -> accepted True": 1,
        },
        None,
        [],
    ),
   (
        "S5C34 DH man in the middle",
        ["solvers/s5c34.py"],
        [
            "honest      : secrets match: True",
            "passive     : Mallory has A and B, no a, no b; 4 guesses, hits: 0",
            "own value   : secrets agree: False",
            "own value   : Mallory computes both sides' secrets: True True -> keys held: 2",
            "mitm a'=1   : Alice's secret = 1, Bob's secret = 1, agree: True",
            "mitm a'=1   : Mallory recovers the message exactly: True",
            "mitm a'=p   : Alice's secret = 0, Bob's secret = 0, agree: True",
            "relay only  : secrets match: True, Mallory's 2 guesses hit: 0",
            "mitm a'=p-1 : Alice's secret = 1, Bob's secret = p-1, same: False",
            "mitm a'=p-1 : Mallory tries both of 2: 1/2 hit on Alice's side",
        ],
        {'passive     : Mallory has A and B, no a, no b; 4 guesses, hits: 0': 1},
        None,
        [],
    ),
   (
        "S5C35 DH parameter injection",
        ["solvers/s5c35.py"],
        [
            "honest      : secrets match: True",
            "passive     : attacker sees A, B, p, g; 4 guesses, hits: 0",
            "one-sided   : Alice's secret is 2044 bits, Bob's secret = 1, agree: False",
            "one-sided   : attacker holds 1, Bob reads: False",
            "one-sided   : Bob's own sends readable with the attacker's 1: True",
            "mitm g'=1   : Alice's secret = 1, Bob's secret = 1, agree: True",
            "mitm g'=1   : attacker computes 1^anything = 1, reads: True",
            "mitm g'=p   : Alice's secret = 0, Bob's secret = 0, agree: True",
            "mitm g'=p-1 : ab even, public values in {1, p-1}: True True, agrees: True, secret is 1, attacker tries 1 and p-1, hits: 1/2",
            "mitm g'=p-1 : ab odd , public values in {1, p-1}: True True, agrees: True, secret is p-1, attacker tries 1 and p-1, hits: 1/2",
            "relay only  : params untouched, attacker's 2 guesses hit: 0",
            "validate g  : g=2 accepted: True, g=1: False, g=p: False, g=p-1: False",
        ],
        {'honest      : secrets match: True': 1, 'passive     : attacker sees A, B, p, g; 4 guesses, hits: 0': 1, "one-sided   : Alice's secret is 2044 bits, Bob's secret = 1, agree: False": 1, 'one-sided   : attacker holds 1, Bob reads: False': 1, "one-sided   : Bob's own sends readable with the attacker's 1: True": 1, "mitm g'=1   : Alice's secret = 1, Bob's secret = 1, agree: True": 1, "mitm g'=1   : attacker computes 1^anything = 1, reads: True": 1, "mitm g'=p   : Alice's secret = 0, Bob's secret = 0, agree: True": 1, "mitm g'=p-1 : ab even, public values in {1, p-1}: True True, agrees: True, secret is 1, attacker tries 1 and p-1, hits: 1/2": 1, "mitm g'=p-1 : ab odd , public values in {1, p-1}: True True, agrees: True, secret is p-1, attacker tries 1 and p-1, hits: 1/2": 1, "relay only  : params untouched, attacker's 2 guesses hit: 0": 1, 'validate g  : g=2 accepted: True, g=1: False, g=p: False, g=p-1: False': 1},
        None,
        [],
    ),
   (
        "S5C36 SRP-6a",
        ["solvers/s5c36.py"],
        [
            "setup    : password stored on the server: False",
            "honest   : client K == server K: True",
            "honest   : server says: accepted",
            "wrong pw : server says: rejected: proof mismatch",
            "wire     : 4 values, 537 bytes; password appears in it: False",
            "wire att.: offline test from A, B, s alone: needs b, so it is a discrete log, not a comparison (measured two lines down)",
            "wire att.: posing as a client instead, 7 guesses take 7 handshakes, accepted on attempt #7",
            "wire offl.: toy group p=23, 7 guesses, 22 exponents tried -> 7 (guess, b) pair(s) fit the transcript, 1 survive the session-key test [(4, 9)] (true pair (4, 9)), handshakes: 0",
            "verifier : stolen s and v, 7 candidates -> hit on guess #7 ('correct horse battery staple')",
            "wrong mv : guard off -> accepted",
            "wrong mv : guard on  -> rejected: A mod N == 0",
            "10 passed, 0 failed",
        ],
        {'ok   ': 10, '10 passed, 0 failed': 1},  # counts
        None,
        [],
    ),
   (
        "S5C37 SRP zero key",
        ["solvers/s5c37.py"],
        [
            "setup    : the two verifiers are different: True",
            "honest   : eve@example.test   -> accepted",
            "honest   : admin@example.test -> accepted",
            "attack   : eve@example.test   A = 0 -> server S = 0, attacker S = 0, same: True",
            "attack   : eve@example.test   no password, no verifier -> accepted",
            "attack   : admin@example.test A = 0 -> server S = 0, attacker S = 0, same: True",
            "attack   : admin@example.test no password, no verifier -> accepted",
            "attack   : K is H(0) and identical on both accounts: True  K = 5341e6b2646979a70e57653007a1f310169421ec9bdd9f1a5648f75ade005af1",
            "attack   : what he gets: a session. password recovered: False",
            "wrong mv : A = 0  -> rejected: A == 0",
            "wrong mv : A = N  -> accepted (guard was A == 0, not A % N)",
            "fix      : with that guard, A = N  -> rejected: A mod N == 0",
            "pin      : standard client S = (B - k*g^x)^(a+u*x), B = 0 -> S = 0: False  (S is 2043 bits, not zero)",
            "pin      : that K is the same H(0) the A = 0 attack already has: True",
            "pin      : the impersonator derives K = H(0) from nothing, so his M2 is the one the client accepts: True",
            "pin      : guard B % N != 0 rejects 0, N, 2N, N*N: True",
            "16 passed, 0 failed",
        ],
        {'ok   ': 16, '16 passed, 0 failed': 1},  # counts
        None,
        [],
    ),
   (
        "S5C38 SRP offline dictionary",
        ["solvers/s5c38.py"],
        [
            "setup    : server file holds salt and v = 2048 bits  password on disk: False",
            "honest   : K agrees: True  K = ee453656048eb5c1196530e79fdb0416",
            "setup    : B_simplified(b)  takes: ['b']",
            "setup    : B_srp6a(b, salt, password) takes: ['b', 'salt', 'password']",
            "setup    : SRP-6a B changes with the password: True",
            "attack   : client sent A = 2048 bits, then one HMAC 0cb8c95087271519...  (salt was the attacker's)",
            "crack    : hit at index 5  password recovered: sunshine",
            "crack    : recovered word rebuilds the real v: True",
            "control  : same 11 guesses without the real word -> hits: 0",
            "wrong mv : u = 0 -> guesses that match the tag: 12 of 12  (every guess gives the same key, so the tag cannot tell them apart)",
            "wrong mv : same loop against SRP-6a B = k*v + g**b -> hits: 0",
            "11 passed, 0 failed",
        ],
        {'11 passed, 0 failed': 1},  # counts
        None,
        [],
    ),
    (
        "S5C39 RSA implemented",
        ["solvers/s5c39.py"],
        [
            "  ok   P is the seed's own output: True",
            "  ok   200 random round-trips: 200",
            "  c(123456789) starts 80a567d36fe18e69",
            "  ok   dec(c1*c2 mod n) == 6, attacker never saw d: 6",
            "  ok   verify(forged) == 111*222: 24642",
            "  ok   PS length for a 16-byte message: 109",
            "  ok   byte flipped in the message silently returns a different message: True",
            "  ok   500 products of two padded blocks, accepted as a message: 0",
            "  ok     of those 500, ones that started 0x00 0x02: 0",
            "  ok   uniform blocks in 2,000,000 that clear the first two-byte test: 27",
            "  ok     ...of those 27, blocks the whole check accepts: 10",
            "  the other 17 died on: PS shorter than 8 bytes (1), no 0x00 separator (16)",
            "27 passed, 0 failed",
        ],
        {'  c(123456789) starts 80a567d36fe18e69': 1},
        None,
        [],
    ),
    (
        "S5C40 E=3 RSA broadcast",
        ["solvers/s5c40.py"],
        [
            "  ok   a ciphertext is not m^3, it is m^3 mod n: True",
            "  ok   c1 is not even a perfect cube: False",
            "  ok   x is a perfect cube: True",
            "  ok   root == plaintext integer: True",
            "  ok   byte-exact plaintext: True",
            "  sha256     ef6dfeb085db1532",
            "  ok   two ciphertexts still recover the message: False",
            "  ok   v1.5 padded: root recovers the block byte-exact: True",
            "38 passed, 0 failed",
        ],
        {'  ok   ': 38},  # counts
        None,
        [],
    ),
    (
        "S6C43 DSA repeated nonce",
        ["solvers/s6c43.py"],
        [
            "  ok   the two signatures share r (same nonce): True",
            "  ok   recovered k equals the signer's nonce: True",
            "  ok   recovered x equals the private key: True",
            "  ok   byte-identical to what the real key makes with the same nonce: True",
            "  ok   with distinct nonces the formula still gives the reused k: False",
            "  x sha256 aede8862ee3c4796",
            "22 passed, 0 failed",
        ],
        {'  ok   ': 22},  # counts
        None,
        [],
    ),
    (
        "S6C42 e=3 signature forgery",
        ["solvers/s6c42.py"],
        [
            "  ok   forging from (n, e) alone gives the same integer as with the full key: True",
            "  ok   1024-bit sha256 body 62 bytes tail 66 needs 86: False",
            "  ok   2048-bit sha256 body 62 bytes tail 194 needs 171: True",
            "  ok   lax verifier ACCEPTS the forgery: True",
            "  ok   strict verifier REJECTS it: False",
            "  ok   ceiling root: the cube keeps the body down to its last byte: True",
            "  ok   floor root: the cube keeps the body down to its last byte: False",
            "  floor ends f1b5a943   (error has grown into the body's last byte)",
            "  sig sha256 8183086a9a223279",
            "21 passed, 0 failed",
        ],
        {'  ok   ': 21},  # counts
        None,
        [],
    ),
    (
        "S6C41 RSA recover oracle",
        ["solvers/s6c41.py"],
        [
            "  ok   an honest signature is not the message: False",
            "  ok   integer 65537th root of c recovers the message: False",
            "  ok   the 'signature' equals the plaintext integer: True",
            "  ok   byte-exact plaintext: True",
            "  sha256     10e496721b9117ca",
            "  ok   toy: signing the message itself does not return it: False",
            "  ok   e = 3: the same one call recovers the message: True",
            "  ok   strict signer refuses the ciphertext: True",
            "  ok   512 raw integers refused with d replaced by None (d never touched): 0",
            "  65536 uniform blocks: 2 start with 00 02, 1 of those signed",
            "  ok   the shape test is a filter, not a message check: True",
            "29 passed, 0 failed",
        ],
        {'  ok   ': 29},  # counts
        None,
        [],
    ),
    (
        "S6C44 DSA real signature file",
        ["solvers/s6c44.py"],
        [
            "  ok   records loaded: True",
            "  ok   distinct r values: True",
            "  ok   r values used more than once: True",
            "  n    11 records, 8 distinct r, 3 r values carried by more than one record",
            "  ok   messages that appear twice: True",
            "  ok   same-message pair has different r: True",
            "  ok   the formula returns k = 0, which no honest signer can use: True",
            "  ok   but that k does not reproduce either r: True",
            "  ok   and g^x mod p is not the published y: True",
            "  ok   and that key does not verify the record it came from: True",
            "  ok   r=110552092811... recovered k reproduces r: True",
            "  ok   r=110552092811... and x reproduces the published y: True",
            "  ok   r=512419620161... recovered k reproduces r: True",
            "  ok   r=512419620161... and x reproduces the published y: True",
            "  ok   r=228998983350... recovered k reproduces r: True",
            "  ok   r=228998983350... and x reproduces the published y: True",
            "  ok   all colliding pairs give the same x: True",
            "  ok   a formula with m and s swapped gives a different key on every pair: True",
            "  wrong  3 distinct keys from 3 pairs, 0 of them the real key",
            "  ok   every pair verified against y: True",
            "  ok   sha1 of x as hex matches the challenge page: True",
            "  ok   my signature verifies under the published y: True",
            "  ok   two honest signatures from the recovered key verify under y: True",
            "  ok   the two honest signatures carry different r: True",
            "  ok   the same formula does not return the private key: True",
            "  ok   the nonce it returns is neither real nonce: True",
            "  ok   second recovery is the same integers: True",
            "25 passed, 0 failed",
        ],
        {'  ok   ': 25},  # counts
        None,
        ["data/44.txt"],
    ),
    (
        "S6C45 DSA parameter tampering",
        ["solvers/s6c45.py"],
        [
            "  ok   honest signature on 'Hello, world' verifies: True",
            "  ok   honest signature on 'Goodbye, world' verifies: True",
            '  ok   and the Hello signature does not verify on Goodbye: True',
            '  ok   signing under g = 0 produces r = 0: True',
            "  ok   the signer's own signature verifies against the naked verifier: True",
            "  ok   a made-up r = 0 signature verifies on 'Hello, world': True",
            "  ok   and the same made-up signature verifies on 'Goodbye, world': True",
            '  ok   a different made-up s also verifies: True',
            "  ok   the r and s range guard rejects the signer's own signature: True",
            '  ok   and every made-up one as well: True',
            '  ok   honest g still passes the guarded verifier: True',
            '  ok   g = p is 0 mod p: True',
            '  ok   signing under g = p also produces r = 0: True',
            '  ok   a made-up r = 0 signature verifies under the naked verifier: True',
            '  ok   and the guard rejects it, same as g = 0: True',
            '  ok   g = p + 1 is 1 mod p: True',
            '  ok   so g^u1 mod p is 1 for a random exponent: True',
            '  ok   magic r passes the range guard: True',
            '  ok   magic s passes the range guard: True',
            "  ok   magic signature verifies on 'Hello, world' (guarded verifier): True",
            "  ok   magic signature verifies on 'Goodbye, world': True",
            '  ok   magic signature verifies on a message neither of us signed: True',
            '  ok   the magic signature is not the honest one (no x, no nonce used): True',
            '  ok   the magic signature fails under the honest generator: True',
            '  ok   second construction gives the same integers: True',
            '  ok   q is prime under ten Miller-Rabin bases: True',
            '  ok   range check 2 <= g <= p-2 rejects g = 0, g = p and g = p + 1: True',
            '  ok   the exponent test g^q mod p == 1 rejects g = 0 and g = p: True',
            '  ok   the exponent test alone lets g = p + 1 through: True',
            '  ok   the order test (order == q) rejects all three bad g: True',
            '  ok   the honest g passes every check: True',
            '31 passed, 0 failed',
        ],
        {'ok   ': 31},
        None,
        [],
    ),
   (
        "S6C46 RSA parity oracle",
        ["solvers/s6c46.py"],
        [
            "oracle on the raw ciphertext agrees match=True",
            "iteration 1024  upper bound as bytes: b'old Medina'",
            "recovered integer re-encrypts    match=True",
            "recovered bytes equal plaintext  match=True",
            "flipped oracle lands elsewhere   match=True   (control)",
            "half iterations fall short       match=True   (control)",
            "5 passed, 0 failed",
        ],
        # {} since 2026-11-20: the conversion removed `## Reproduce this`, and a
        # count can only be read off that section's slice. The same five lines
        # are still published, in the step boxes; each is checked by `wants`.
        {'match=True': 7, '5 passed, 0 failed': 1},  # counts
        None,
        [],
    ),
   (
        "S6C47 PKCS#1 v1.5 padding oracle",
        ["solvers/s6c47.py"],
        [
            "oracle says the real ciphertext is padded match=True",
            "recovered block                    00020c31567ba0c5ea10355a7fa4c9ee14395e83006b69636b2069742c204343",
            "attack converged on one integer     match=True",
            "recovered block is byte-exact       match=True",
            "recovered integer re-encrypts       match=True",
            "always-yes oracle does not recover it match=True",
            "always-yes answer is a legal block  match=True",
            "second run is identical             match=True",
            "7 passed, 0 failed",
        ],
        {"match=True": 7},
        None,
        [],
    ),
    (
        "S6C48 Bleichenbacher complete case",
        ["solvers/s6c48.py"],
        [
            "oracle says the real ciphertext is padded match=True",
            "recovered block                    00020c31567ba0c5ea10355a7fa4c9ee14395e83a8cdf2183d6287acd1f61c41668bb0d5fa20456a8fb4d9fe24496e93b8dd03284d7297bce1072c51769bc0e50b30557a9fc4e90f34597ea3c8ed13385d82a7cc006b69636b2069742c204343",
            "rounds                             736",
            "oracle calls                       96884",
            "step 5 ran over several ranges      match=True",
            "64-way split of the start set converges the same match=True",
            "second run is identical             match=True",
            "8 passed, 0 failed",
        ],
        {"match=True": 8},
        None,
        [],
    ),
    (
        "S7C49 CBC-MAC forgery",
        ["solvers/s7c49.py"],
        [
            "part 1  names same length (Tom / MMM), messages same length   True",
            "part 1  forged request, attacker's own MAC     None",
            "part 1  forged request, same MAC, IV moved     (b'Tom', b'Mallory', 1000000)",
            "part 1  strict verifier accepts the forgery    False",
            "part 2  victim request as captured             from=Tom&tx_list=Bob:5",
            "part 2  forged request before the splice       None",
            "part 2  forged request, attacker's own MAC     (b'Tom', [(b'Mallory', 1000000)])",
            "part 2  strict verifier accepts the forgery    False",
            "second run is identical             match=True",
            "7 passed, 0 failed",
        ],
        {'strict verifier accepts the forgery': 2, '7 passed, 0 failed': 1},
        "Crypto",
        [],
    ),
   (
        "S7C50 hashing with CBC-MAC",
        ["solvers/s7c50.py"],
        [
            "  pkcs7   : 296b8d7cb78a243dda4d0a61d33bbdd1  MATCH",
            "  naive splice MAC : dc547889e35ad4b981507c9ec9db577f  == published: False",
            "  MAC run 1      : 296b8d7cb78a243dda4d0a61d33bbdd1  == published: True",
            "  MAC run 2      : 296b8d7cb78a243dda4d0a61d33bbdd1  == published: True",
            "  tail has no line terminator (stays inside the // comment): True",
            "  shipped tail          : no 0x0a, so allowing 0x0a changes nothing",
            "  s xor D(that)                          : b0df933be68f57f7fcdca004e21bd5a6  == forced block: True",
            "  D(that) xor first block                : 00000000000000000000000000000000  is the zero IV: True",
            "  forced block          : 678eca4a388435a68e768a34339e0a22  contains 0x0a: True",
            "  MAC                   : 296b8d7cb78a243dda4d0a61d33bbdd1  == published: True",
        ],
        {'  pkcs7   : 296b8d7cb78a243dda4d0a61d33bbdd1  MATCH': 1, '  naive splice MAC : dc547889e35ad4b981507c9ec9db577f  == published: False': 1, '  MAC run 1      : 296b8d7cb78a243dda4d0a61d33bbdd1  == published: True': 1, '  MAC run 2      : 296b8d7cb78a243dda4d0a61d33bbdd1  == published: True': 1, '  tail has no line terminator (stays inside the // comment): True': 1},
        "Crypto",
        [],
    ),
   (
        "S7C51 compression ratio",
        ["solvers/s7c51.py"],
        [
            "  ok   the secret is 24 bytes: 24",
            "  ok   two ciphertexts of nearly the same request barely agree: True",
            "  ok   recovered cookie equals the secret: b'ZG9nZ29lcyB0aGUgd2lzZQ=='",
            "  ok   the two compressed requests differ in 3 bytes: 3",
            "  ok   with one nonce for both, the ciphertexts agree in all but those 3: 106",
            "  ok   every position had exactly one shortest candidate:",
            "  ok   reversed alphabet recovers the same cookie:",
            "  ok   the same code recovers a different cookie:",
            "  cookie sha256 c82e6883508bc653",
            "14 passed, 0 failed",
        ],
        {'  ok   the secret is 24 bytes: 24': 1, '  ok   two ciphertexts of nearly the same request barely agree: True': 1, "  ok   recovered cookie equals the secret: b'ZG9nZ29lcyB0aGUgd2lzZQ=='": 1, '  ok   the two compressed requests differ in 3 bytes: 3': 1, '  ok   with one nonce for both, the ciphertexts agree in all but those 3: 106': 1, '  ok   every position had exactly one shortest candidate:': 1, '  ok   reversed alphabet recovers the same cookie:': 1, '  ok   the same code recovers a different cookie:': 1, '  cookie sha256 c82e6883508bc653': 1, '14 passed, 0 failed': 1},
        "Crypto",
        [],
    ),
   (
        "S7C52 iterated hash multicollisions",
        ["solvers/s7c52.py"],
        [
            "  block 0..15 from state 0x0000 -> 0x7aca",
            "  16 colliding pairs in 4016 compression calls",
            "  state after 16 slots: 0xad31",
            "  all 65536 re-hashed one by one, distinct hashes = 1: True",
            "  the hash they share: 0xdb8f",
            "  second run from the same seed: same pairs, same messages, same hashes: True",
            "  they collide under both f and g: True",
            "  g(mi) = 0x5a88bc48  g(mj) = 0x5a88bc48",
            "10 passed, 0 failed",
        ],
        {'  ok   ': 10},  # counts
        "Crypto",
        [],
    ),
   (
        "S7C53 expandable messages",
        ["solvers/s7c53.py"],
        [
            "  known input gives the expected 16-bit value: True",
            "  final state of every route: 56414",
            "  compression calls for the whole structure: 76021",
            "  ok   every slot's two branches land on the same state: True",
            "  shortest: 16 blocks -> 56414",
            "  longest : 65551 blocks -> 56414",
            "  distinct route lengths: 65536",
            "  ok   route lengths are exactly K .. K+2^K-1: True",
            "  lengths covered: 16 .. 65551 blocks, all landing on 56414",
            "  M = 65536 blocks, hash 41187",
            "  intermediate states mapped: 41471 distinct of 65536",
            "  ok   forged message hashes to M's hash: True",
            "  ok   the whole-message route costs 32769x more for the same eight guesses: True",
            "15 passed, 0 failed",
        ],
        {"56414": 4, "15 passed, 0 failed": 1},
        "Crypto",
        [],
    ),
   (
        "S7C54 Nostradamus",
        ["solvers/s7c54.py"],
        [
            "  ok   a different input gives a different value: True",
            "  wrong move: 8 preimage scans, 8 hits, median 55650, min 3744, max 141202",
            "  ok   every preimage scan found its target: True",
            "  diamond cost: 119396 compressions for 8 levels",
            "  ok   every route really lands on the published hash: True",
            "  published hash: 28307",
            "  ok   message A hashes to the published value: True",
            "  ok   message B hashes to the published value: True",
            "  ok   second build from the same seed: same hash, same routes: True",
            "7 passed, 0 failed",
        ],
        {"ok   ": 7},
        "Crypto",
        [],
    ),
   (
        "S7C55 MD4 collision",
        ["solvers/s7c55.py"],
        [
            "  block 1: 79058e5ad5aace5ec02203298594cb646e8579abec82afef240a5fa69a890820fc22cfac92afcd2a72c37475278d17ea8e01815869706974f9bfffff039f674c",
            "  block 2: 79058e5ad5aace5ec02203298594cb646e8579abec82afef240a5fa69a890820fc22cfac92afcd2a72c37475278d17ea8f01815869706974f9bfffff039f674c",
            "  bytes differing: 1 (at [48]), one word-12 increment",
            "  ok   the two blocks are 64 bytes: True",
            "  ok   the two blocks differ: True",
            "  pycryptodome md4(block 1): e1df06152f867c3e48b836b8a2ef6860",
            "  pycryptodome md4(block 2): e1df06152f867c3e48b836b8a2ef6860",
            "  ok   an independent implementation agrees they collide: True",
            "  my own md4 (RFC 1320) block 1: e1df06152f867c3e48b836b8a2ef6860",
            "  my own md4 (RFC 1320) block 2: e1df06152f867c3e48b836b8a2ef6860",
            "  ok   my implementation agrees with the independent one: True",
            "  compressions spent finding it: 10506100",
            "  ok   padding is identical for both, so the full-message digests collide: True",
            "  wrong move: 1000000 random 64-byte pairs hashed, 0 collisions; expected 2.9e-33",
            "  ok   random pairs do not collide by chance, at any affordable count: True",
            "6 passed, 0 failed",
        ],
        # Counted claim: the reproduce block publishes six "ok   " per-check pass
        # lines and the solver's own last line says "6 passed". If either side
        # drifts (a check dropped from the prose, or the solver stops printing
        # one), this count disagrees and the case goes red. First slice of the
        # counting milestone; the other cases gain the same field over time.
        {"ok   ": 6},
        "Crypto",
        ["data/s7c55_pair.txt"],
    ),
   (
        "S7C56 RC4 single-byte bias",
        ["solvers/s7c56.py"],
        [
            "  recovered: BE SURE TO DRINK YOUR OVALTINE",
            "  ok   every byte cleared 3 sigma: True",
            "  ok   it loses exactly one byte: True",
            "  ok   that byte's margin is under 1 sigma, so the run flags itself: True",
            "9 passed, 0 failed",
        ],
        {'  recovered: BE SURE TO DRINK YOUR OVALTINE': 1, '  ok   every byte cleared 3 sigma: True': 1, '  ok   it loses exactly one byte: True': 1, "  ok   that byte's margin is under 1 sigma, so the run flags itself: True": 1, '9 passed, 0 failed': 1},
        None,
        [
            "data/s7c56_bias.txt",
            "data/s7c56_bias2.txt",
            "data/s7c56_recovery.txt",
            "data/s7c56_below_threshold.txt",
        ],
    ),
   (
        "crypto_10 hash dead end",
        ["solvers/hashroom.py"],
        [
            "publishes  : 7a7a24998b470916a61dcd2e08059d7f1d0901c30636aaa3eec52930633fe12c",
            "reproducible here: 380105 candidates from committed wordlists, hit=None",
        ],
        {"publishes  :": 1, "reproducible here:": 1, "hit=None": 3},
        None,
        ["data/encoded.txt", "data/words10k.txt", "data/words_alpha.txt"],
    ),
    (
        "P1 stack overflow, return to win",
        ["solvers/pwn01.py"],
        [
            "  ok   the program never calls win on its own",
            "  ok   a clean exit proves nothing: no crash, no flag",
            "  ok   a crash proves nothing either: no flag came out",
            "  ok   win ran and printed the flag the source never offers",
            "  ok   address one byte early: ret reads a shifted address, misses win",
            "5 passed, 0 failed",
        ],
        {'  ok   ': 5, '5 passed, 0 failed': 1},  # counts
        "gcc",
    ),
    (
        "P2 printf writes into a variable it was only reading",
        ["solvers/pwn02.py"],
        [
            "  ok   the program never prints the flag without authorization",
            "  ok   a clean exit proves nothing: no crash, no flag",
            "  ok   leaked addresses look like progress and are not the flag",
            "  ok   a crash is not a win either",
            "  ok   the argument position is found, not assumed",
            "  ok   wrote 1 into authorised and the flag came out",
            "  ok   an address one slot past the slot the write names dies on the write",
            "  ok   the text's padding puts the address at byte 10, not one slot earlier",
            "  ok   a crash names nothing: the other fault dies with the same bytes",
            "9 passed, 0 failed",
        ],
        {'  ok   the program never prints the flag without authorization': 1, '  ok   a clean exit proves nothing: no crash, no flag': 1, '  ok   leaked addresses look like progress and are not the flag': 1, '  ok   a crash is not a win either': 1, '  ok   the argument position is found, not assumed': 1, '  ok   wrote 1 into authorised and the flag came out': 1, '9 passed, 0 failed': 1},
        "gcc",
    ),
]
# The bytes each case is allowed to read, pinned by sha256.
#
# Added 2026-10-27 after Dylan flipped one byte in an input and watched the run
# stay green. content= already hashes data/, so the flip did show up in the
# receipt -- and nothing compared it to an expected value, so a corrupted input
# printed a different receipt and still passed. A reported hash is not a check.
# The whole-repo content hash cannot pin itself (verify.py is inside it), so the
# pinning is per input file. Every file a case reads must appear here; a case
# that lists a data file with no entry FAILS as an unpinned input.
DATA_SHA = {
    "data/20.txt": "b742803c4fa1ee6b4e400e03a081ba46f559dad7b69012fd1582cbc5f1c8b2cd",
    "data/6.txt": "9cce7ff2a0ade90b54c0e20ee8283c0cd8caa7663f995eff2d7b9ace3bd53d8d",
    "data/c19_ciphertexts.txt": "b9a7d92358b51e616462b6f3866ab6a66e5dab1b32ad8738bc7bb2f9eea085be",
    "data/corpus/pg1342.txt": "3f6bb9d6f78e0293b56acd4714dd68cb7d6d1d293402031ce9d5a216bcaf9d75",
    "data/corpus/pg1661.txt": "922e2a12ccb43a4c9544c260b2166c6ad2097aeb5957faeee113f173bb857cd0",
    "data/corpus/pg1727.txt": "ffbdb29c3dda284b65c11243db1a98167826a70c81bca2ed4b6232f86c905fb9",
    "data/encoded.txt": "6816a8f0788b3f9edbe353384dddad9c839a1f9159065d3c98545f2993f9495c",
    "data/words10k.txt": "9c965d384526facc59260e94f8ccff1582633fa385004abe1455ed457062acbc",
    "data/words_alpha.txt": "3ed0c94610d8bcf7c11bbb49c56aa49c7234d32b66824df91f554169e572da48",
    "data/44.txt": "d1ab3c2f18f85c38e7701a3998fe03b6087fe8a2f202ea45aa66f45314e09698",
    "data/s7c55_pair.txt": "f63a0f56c5da8479f2db729d5d946d1380b9334eabed75339311c3915b7f3585",
    "data/s7c56_bias.txt": "0ec849e9369bc0abed936786c78a08a282b26a7f0cd65d0a80620bf287f85f38",
    "data/s7c56_bias2.txt": "cf92d43766750135d218903d9ff351f04f111320c9564ca09ccc5d8ce257e863",
    "data/s7c56_recovery.txt": "5249ff3e1293316c195f1bcef1ed3d8f562982e37760de5935535a374bdbc52b",
    "data/s7c56_below_threshold.txt": "f14e466be53bbc68b52fbf63443bd94f4555e25ad31360e12d8aa40b70315620",
}

# Case name -> the case file that publishes its expected line.
# Added 2026-10-27: the expected strings live in CASES, so editing a case file
# used to turn nothing red. The published line was documentation, not the thing
# being checked, and a case file could disagree with its own solver forever.
# doc_drift() compares the two now, so either side moving is a FAIL.
DOCS = {
    "P1 stack overflow, return to win": "casefiles/pwn01_stack_buffer.md",
    "P2 printf writes into a variable it was only reading":
        "casefiles/pwn02_format_string.md",
    "S1C6 repeating-key XOR": "casefiles/cryptopals_s1c6_repeating_xor.md",
    "S2C12 ECB byte-at-a-time": "casefiles/cryptopals_s2c12_ecb_byteatatime.md",
    "S3C17 CBC padding oracle": "casefiles/cryptopals_s3c17_padding_oracle.md",
    "S3C18 CTR implemented": "casefiles/cryptopals_s3c18_ctr_implement.md",
    "S3C19 fixed-nonce CTR": "casefiles/cryptopals_s3c19_fixed_nonce_ctr.md",
    "S3C20 fixed-nonce CTR, real data": "casefiles/cryptopals_s3c20_fixed_nonce_ctr_crib_drag.md",
    "S3C21 MT19937": "casefiles/cryptopals_s3c21_mt19937.md",
    "S3C22 MT19937 timestamp seed": "casefiles/cryptopals_s3c22_mt19937_timestamp_seed.md",
    "S3C23 clone MT19937 from output": "casefiles/cryptopals_s3c23_mt19937_clone.md",
    "S3C24 MT19937 stream cipher": "casefiles/cryptopals_s3c24_mt19937_stream.md",
    "S3C25 MT19937 with the low bit cut": "casefiles/cryptopals_s3c25_mt19937_cut_bit.md",
    "S4C25 CTR edit oracle": "casefiles/cryptopals_s4c25_ctr_edit.md",
    "S4C26 CTR bitflipping": "casefiles/cryptopals_s4c26_ctr_bitflip.md",
    "S4C27 CBC with IV = key": "casefiles/cryptopals_s4c27_cbc_iv_key.md",
    "S4C28 SHA-1 length extension": "casefiles/cryptopals_s4c28_sha1_length_extension.md",
    "S5C34 DH man in the middle": "casefiles/cryptopals_s5c34_dh_mitm.md",
    "S5C35 DH parameter injection": "casefiles/cryptopals_s5c35_dh_bad_g.md",
    "S5C36 SRP-6a": "casefiles/cryptopals_s5c36_srp.md",
    "S5C37 SRP zero key": "casefiles/cryptopals_s5c37_srp_zero_key.md",
    "S5C38 SRP offline dictionary": "casefiles/cryptopals_s5c38_srp_offline_dict.md",
    "S5C39 RSA implemented": "casefiles/cryptopals_s5c39_rsa_implement.md",
    "S5C40 E=3 RSA broadcast": "casefiles/cryptopals_s5c40_rsa_broadcast.md",
    "S6C41 RSA recover oracle": "casefiles/cryptopals_s6c41_rsa_recover_oracle.md",
    "S6C42 e=3 signature forgery": "casefiles/cryptopals_s6c42_rsa_e3_forgery.md",
    "S6C43 DSA repeated nonce": "casefiles/cryptopals_s6c43_dsa_repeated_nonce.md",
    "S6C44 DSA real signature file": "casefiles/cryptopals_s6c44_dsa_real_file.md",
    "S6C45 DSA parameter tampering": "casefiles/cryptopals_s6c45_dsa_parameter_tampering.md",
    "S6C46 RSA parity oracle": "casefiles/cryptopals_s6c46_rsa_parity_oracle.md",
    "S6C47 PKCS#1 v1.5 padding oracle": "casefiles/cryptopals_s6c47_pkcs1_padding_oracle.md",
    "S6C48 Bleichenbacher complete case": "casefiles/cryptopals_s6c48_bleichenbacher_complete.md",
    "S7C49 CBC-MAC forgery": "casefiles/cryptopals_s7c49_cbcmac_forgery.md",
    "S7C50 hashing with CBC-MAC": "casefiles/cryptopals_s7c50_cbcmac_hash.md",
    "S7C51 compression ratio": "casefiles/cryptopals_s7c51_compression_ratio.md",
    "S7C52 iterated hash multicollisions": "casefiles/cryptopals_s7c52_multicollisions.md",
    "S7C53 expandable messages": "casefiles/cryptopals_s7c53_expandable_messages.md",
    "S7C54 Nostradamus": "casefiles/cryptopals_s7c54_nostradamus.md",
    "S7C55 MD4 collision": "casefiles/cryptopals_s7c55_md4_collision.md",
    "S7C56 RC4 single-byte bias": "casefiles/cryptopals_s7c56_rc4_bias.md",
    "crypto_10 hash dead end": "casefiles/crypto_10_hash_FINAL.md",
}

HEREDOC = re.compile(r"<<-?\s*['\"]?(\w+)['\"]?")


def fenced_output(text):
    """Every pasted machine-output line in a newer-shape case file, nothing else.

    Files written after 2026-11-20 have no `## Reproduce this` block: the run is
    pasted per step, a `$` line with its output underneath. The rule above still
    holds -- output is evidence, prose is a claim about output -- so this keeps
    fenced lines only, drops every `$` command line, and drops `c`-tagged boxes,
    which quote the target's source rather than a run.

    A `$ python3 - <<'PY'` command carries its program under it, and a program is
    not output: the body is skipped up to and including its terminator, or the
    slice would count a string that appears in both the code and the run it
    prints (found on s3c18 step 2, where the counter-block format string sits in
    the heredoc and the lines it prints).

    Fence parsing is duplicated here instead of imported from check_shape.py on
    purpose: prog_id() hashes this file and not that one, so a gate whose
    behaviour changed when another file changed would print a receipt for a tree
    it never read. The residual risk is not zero and is named on purpose: a
    drawing line that happens to contain the pattern is counted. That lands as a
    number mismatch a reader can see, not a silent pass.
    """
    out = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        if lines[i].startswith("```"):
            tag = lines[i][3:].strip()
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                line = lines[i]
                i += 1
                if tag == "c":
                    continue
                if not line.lstrip().startswith("$"):
                    out.append(line)
                    continue
                m = HEREDOC.search(line)
                if not m:
                    continue
                delim = m.group(1)
                while i < len(lines) and lines[i].strip() != delim:
                    i += 1
                i += 1  # the terminator line itself
            i += 1
            continue
        i += 1
    return "\n".join(out)


def reproduce_section(text):
    """The `## Reproduce this` block of a case file, up to the next H2.

    Counting is done over this slice, not the whole document: a line that says
    "three match lines" in prose is a claim about output, and a claim about
    output is only evidence when the output itself is pasted there.
    """
    marker = "## Reproduce this"
    # Anchored to the start of a line, and that is the bug this fixes: an
    # unanchored find() matched the phrase where a newer-shape file mentions it
    # in a backticked note ("the `## Reproduce this` block; its eight steps now
    # come from commands"), so the counted slice was the tail of the page
    # instead of a run. Found 2026-12-15 on s3c18, which has no such heading.
    m = re.search(r"^" + re.escape(marker) + r".*$", text, re.M)
    if not m:
        return ""
    at = m.start()
    nxt = text.find("\n## ", at + len(m.group(0)))
    return text[at:] if nxt < 0 else text[at:nxt]

# 3600, not 1800, since 2026-11-08. The 1800 stood for about four hours and
# the very next full run printed S6C48 at 2281.0s. That run carried whatever
# VERIFY_TIMEOUT my shell had set and I did not write it down, so 2281 is not a
# measurement of the default, and it was taken while a second run shared the
# single core. It is still a printed number above 1800 on ordinary hardware,
# which is enough to say: a default that sits below a wall we have actually
# printed will hand a correct case a FAIL row. 3600 is a ceiling, not a
# measurement of how long the case needs. Lazarro hit the same wall
# independently (his row 17), so it is not one slow box. The case file's own
# "eight minutes" is still waiting on a clean single-case run.
TIMEOUT = int(os.environ.get("VERIFY_TIMEOUT", "3600"))
# Seconds are kept out of the output by default so two runs compare byte for
# byte. Set VERIFY_TIMING=1 if you want them on every line.
TIMING = os.environ.get("VERIFY_TIMING") == "1"
# A case slower than this gets its seconds printed even when VERIFY_TIMING is
# off: the slow case is the one where a reader needs to know that the clock,
# not the case, is what he is watching. rows= hashes only STATUS:name, so the
# receipt is unaffected either way (checked, not assumed, 11-08).
SLOW = 60


def stamp_for(took):
    if TIMING or took >= SLOW:
        return f" ({took:.1f}s)"
    return ""


def have(dep):
    """Is this case's dependency here?

    A python module is importable. Anything else is a program on PATH: the pwn
    case needs a compiler, and asking `import gcc` would have answered no on
    every machine while the compiler sat right there. First dependency that is
    not a module, so this is where that distinction gets made.
    """
    try:
        __import__(dep)
        return True
    except Exception:
        return shutil.which(dep) is not None


def doc_drift(name, wants, want_counts):
    """Problems where the case file does not publish what this file checks.

    A counting pattern is only documented if the case file states the count near
    it (a digit or the number word), because "three match lines" and "two match
    lines" are different claims and both read like evidence.
    """
    docfile = DOCS.get(name)
    if not docfile:
        return ["no case file mapped for this case"]
    path = os.path.join(ROOT, docfile)
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return ["case file missing: " + docfile]
    problems = []
    for w in wants:
        if w not in text:
            problems.append(docfile + " does not publish checked line: " + repr(w))
    section = reproduce_section(text)
    where = "its reproduce block"
    if not section:
        # Newer-shape file: there is no "## Reproduce this" heading to cut at,
        # so the pasted per-step boxes are the publish site. s3c18 onward.
        section = fenced_output(text)
        where = "its pasted output"
    for pat, n in want_counts.items():
        if pat not in section:
            problems.append(docfile + " does not publish checked pattern: " + repr(pat))
            continue
        got = section.count(pat)
        if got != n:
            problems.append(
                docfile + " publishes " + repr(pat) + " " + str(got)
                + " time(s) in " + where + ", verify.py expects " + str(n)
            )
    return problems


def glossary_wire():
    """Does every glossary entry point at a step where the word is used?

    A reader who understood every definition still said the terms were the
    barrier, because the definitions were not connected to the break. A term
    defined and never placed is a dictionary entry, not a glossary, so this is
    checkable: every bold entry must be followed by a "Where you meet it" line
    before the next entry, and every case file it names must exist.

    Kept separate from the case count on purpose: it is a docs gate, not a
    twelfth case, so the published "11 cases" stays true.
    """
    path = os.path.join(ROOT, "GLOSSARY.md")
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return ["GLOSSARY.md is missing"], 0
    entries = re.findall(r"^\*\*([^*]+)\*\*", text, re.M)
    blocks = re.split(r"^\*\*[^*]+\*\*", text, flags=re.M)[1:]
    problems = []
    for name, block in zip(entries, blocks):
        body = block
        if "Where you meet it" not in body:
            problems.append("glossary entry has no Where you meet it line: " + name.strip())
    known = {f for f in os.listdir(os.path.join(ROOT, "casefiles"))}
    for ref in set(re.findall(r"(?:casefiles/)?" + r"([a-z0-9_]+_s\d+c\d+[a-z0-9_]*\.md)", text)):
        if ref not in known:
            problems.append("glossary points at a case file that does not exist: " + ref)
    return problems, len(entries)


def data_integrity(files):
    """Input bytes must be the ones the published result was produced from.

    A result checked against a solver's own output is a quality gate. A result
    checked against the specific bytes that went in is an integrity gate, and
    only the second one can tell a corrupted input from a good solve.
    """
    problems = []
    for rel in files:
        want = DATA_SHA.get(rel)
        if want is None:
            problems.append(rel + " has no pinned sha256 (unchecked input)")
            continue
        try:
            with open(os.path.join(ROOT, rel), "rb") as fh:
                got = hashlib.sha256(fh.read()).hexdigest()
        except OSError:
            continue  # already reported as missing
        if got != want:
            problems.append(
                rel + " sha256 " + got[:16] + " does not match pinned " + want[:16]
            )
    return problems


def run_one(name, argv, wants, want_counts, dep, datafiles=()):
    label = f"{name:<34}"
    if dep and not have(dep):
        return "SKIP", label + " skipped, needs " + dep + " (" + SKIP_HINT.get(dep, "install " + dep) + ")"
    script = os.path.join(ROOT, argv[0])
    if not os.path.exists(script):
        return "FAIL", label + " missing " + argv[0]
    absent = [f for f in datafiles if not os.path.exists(os.path.join(ROOT, f))]
    if absent:
        # Not a drift: the solver never got to speak. Say which side is broken.
        return "FAIL", label + " missing data file(s): " + ", ".join(absent)
    changed = data_integrity(datafiles)
    if changed:
        # The solver never got to speak: the input is not the one the expected
        # line came from, so any result here is a statement about other bytes.
        return "FAIL", label + " input integrity\n    " + "\n    ".join(changed)
    drift = doc_drift(name, wants, want_counts)
    if drift:
        # The run would have passed. It fails because the thing I told you to
        # read no longer says what the thing I told you to run checks.
        return "FAIL", label + " case file disagrees with verify.py\n    " + "\n    ".join(drift)
    started = time.time()
    try:
        proc = subprocess.run(
            [sys.executable] + argv,
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        # Says which side broke. A timeout is a statement about the clock, not
        # about the case, and a reader should not have to guess which one he is
        # holding. VERIFY_TIMEOUT names the knob.
        return "FAIL", (
            label + f" timed out after {TIMEOUT}s (VERIFY_TIMEOUT)"
            " -- that says the clock ran out, not that the case is wrong"
        )
    out = proc.stdout.decode("utf-8", "replace")
    took = time.time() - started

    missing = [w for w in wants if w not in out]
    wrong_counts = [
        (pat, n, len(re.findall(re.escape(pat), out)))
        for pat, n in want_counts.items()
        if len(re.findall(re.escape(pat), out)) != n
    ]
    if proc.returncode != 0 and not missing:
        stamp = stamp_for(took)
        return "FAIL", label + f" exit {proc.returncode}{stamp}\n" + out
    if missing or wrong_counts:
        stamp = stamp_for(took)
        detail = label + " DRIFTED" + stamp
        for w in missing:
            detail += f"\n    expected line not found: {w!r}"
        for pat, n, got in wrong_counts:
            detail += f"\n    expected {n}x {pat!r}, got {got}"
        detail += "\n    ---- solver output ----\n" + out
        return "FAIL", detail
    stamp = stamp_for(took)
    return "PASS", label + " ok" + stamp


def _tree_hash(parts):
    """sha256 over the named files, in the order given, path included.

    Same bytes on two machines -> same hash, whatever the channel. Computed
    from the files being run, so it cannot depend on git, an archive, or a
    filled BUILD.
    """
    h = hashlib.sha256()
    for rel in parts:
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path):
            continue
        h.update(rel.encode())
        h.update(b"\0")
        with open(path, "rb") as fh:
            h.update(fh.read())
        h.update(b"\0")
    return h.hexdigest()[:16]


def _sig_tree(parts):
    """size and mtime, per file, for the same files the hashes cover.

    Added 2026-12-30. The DIRTY guard compares content hashes taken at the
    start and at the end, which sees an edit that stays edited and is blind to
    one that is put back before the run ends: same bytes at both ends, rows
    measured against bytes that existed only in the middle. A stat signature
    moves on any write, including the write that restores the old bytes, so
    the two guards answer different questions and neither replaces the other.
    """
    out = {}
    for rel in parts:
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path):
            continue
        try:
            st = os.stat(path)
        except OSError:
            continue
        out[rel] = (st.st_size, st.st_mtime_ns)
    return out


def _dir_files(*subdirs):
    out = []
    for sub in subdirs:
        d = os.path.join(ROOT, sub)
        if not os.path.isdir(d):
            continue
        for name in sorted(os.listdir(d)):
            out.append(f"{sub}/{name}")
    return out


def prog_id():
    """Hash of the bytes that decide what runs: verify.py and solvers/.

    Split out of the old content_id() on 2026-11-05, because Atsu read the
    receipt and found what it could not say: content= lumped the code, the
    case-file prose and the input data into one hash, so a typo in a sentence
    and a dead solver printed the same receipt.

    Split again on 2026-11-08, because Lazarro cloned this repo, compared it at
    two builds, and found the remaining lie: data/ was still inside this hash.
    One appended fetch result moved code= while every line of Python stood
    still. A number labelled "code" has to be able to say no when only the
    input changed.
    """
    return _tree_hash(["verify.py"] + _dir_files("solvers"))


def data_id():
    """Hash of the bytes the solvers read: data/.

    Separate from prog_id() because a refetch is a fact about the world, not a
    change to the attack. If data= moves and prog= does not, the same program
    is reading different input. That is a different claim from "the code
    changed" and it should not be spelled the same way.
    """
    return _tree_hash(_dir_files("data"))


def prose_id():
    """Hash of the text the run checks against: casefiles/.

    Separate from prog_id() because it answers a different question. If prog=
    is stable and prose= moved, the run is the same program reading different
    sentences, which is docs drift. If prose= is stable and prog= moved, the
    program changed under a fixed standard. The receipt is only as useful as
    its ability to tell those two apart.
    """
    return _tree_hash(_dir_files("casefiles"))


def manifest():
    """What the suite says should be here, printed instead of implied.

    Added 2026-11-11, from tickfoundry on moltbook: the rows set can be the
    lying part. A row is written by a case that ran, so a case that was deleted
    from CASES, or never reached, leaves no row and the run still prints green.
    Before this, the only way to catch a dropped case was to compare prog=
    against an older receipt, which means a reader needed a prior receipt to
    ask a question about this one.

    So the receipt carries the declared count and a hash of the declared case
    names, computed from CASES and never from the rows. A reader can read
    cases=2 manifest=2:<hash> and ask whether 2 is right without having run
    anything, and a run that asks for a subset prints fewer cases than the
    manifest on purpose instead of looking like a short suite.
    """
    names = "\n".join(c[0] for c in CASES)
    return len(CASES), hashlib.sha256(names.encode()).hexdigest()[:16]


# The manifest this file is supposed to have, written down where the case list
# cannot move it quietly.
#
# Added 2026-12-30. The manifest above is computed from CASES at run time, so it
# always agrees with the list it was computed from -- which means deleting a
# case and committing the deletion prints cases=40 manifest=40:<hash of the 40
# left>, a smaller number that is perfectly consistent with itself. Nothing in
# the run disagrees with it, and a reader has no prior receipt to compare
# against unless they already had one. tickfoundry's point, 11-11, one level
# down: a declared count is only a check if something else declared it first.
#
# So the value lives here, inside verify.py, which prog= covers. Moving CASES
# without moving this line fails the run before a single case starts, and the
# diff that moves it is visible in prog= on every receipt after it. Rewrite it
# with `python3 verify.py --write-manifest`, which prints the line to paste and
# nothing else: an automatic write would be the same defect with a friendlier
# face.
DECLARED_MANIFEST = "41:7e9058f93486afcc"


def receipt_line(build, src, prog, data, prose, rows, man):
    """One line that names the program, the data, the prose and the result set.

    Build is the commit or archive tag; src is which channel answered; prog,
    data and prose are computed from the bytes being run; rows is what the run
    actually printed, in order. Four hashes now, because there are four claims
    and they move for different reasons.

    History, kept because each part of this line exists because someone caught
    it missing: name the build (Enzo, 10-27), then name the source channel
    (Dylan, 10-27), split code from prose (Atsu, 11-05, reading the old
    content= and pointing out that it hashed the files together with the
    sentences), then split code from the input data it reads (Lazarro, 11-08,
    reading a green receipt and pointing out that code= had moved because one
    data file was appended).
    """
    material = "\n".join(f"{status}:{name}" for status, name in rows)
    digest = hashlib.sha256(material.encode()).hexdigest()[:16]
    counts = {k: sum(1 for st, _ in rows if st == k) for k in ("PASS", "FAIL", "SKIP")}
    return (
        f"receipt: build={build} src={src} prog={prog} data={data} prose={prose} cases={len(rows)} "
        f"manifest={man[0]}:{man[1]} "
        f"pass={counts['PASS']} fail={counts['FAIL']} skip={counts['SKIP']} "
        f"rows={digest}"
    )


def main():
    args = sys.argv[1:]
    if "--write-manifest" in args:
        man = manifest()
        print(f"pin: {man[0]}:{man[1]}")
        print(f'paste into verify.py: DECLARED_MANIFEST = "{man[0]}:{man[1]}"')
        print("then commit it. This command writes nothing: a pin that moves itself is not a pin.")
        return 0
    want_receipt = "--receipt" in args
    picks = [a for a in args if a != "--receipt"]
    build, src = build_id()
    prog, data, prose = prog_id(), data_id(), prose_id()
    man = manifest()
    pin = f"{man[0]}:{man[1]}"
    if pin != DECLARED_MANIFEST:
        print(f"[FAIL] manifest pin: CASES says {pin}, this file declares {DECLARED_MANIFEST}")
        print("       A case was added or removed without the pin moving with it. The rows")
        print("       would describe a suite nobody declared, so no case is run and there is")
        print("       no receipt. If the change is intended, run:")
        print("       python3 verify.py --write-manifest and commit the line it prints.")
        return 1
    # Stat signatures before the run, see _sig_tree: content hashes at both ends
    # cannot see an edit that was put back before the end.
    watch = ["verify.py"] + _dir_files("solvers", "data", "casefiles")
    sig = _sig_tree(watch)
    print(
        f"build: {build} (from {src}) prog={prog} data={data} prose={prose} "
        f"manifest={man[0]}:{man[1]} pin=ok",
        flush=True,
    )
    cases = [
        c for c in CASES if not picks or any(p.lower() in c[0].lower() for p in picks)
    ]
    if not cases:
        print("no case matched", picks)
        return 1
    results = []
    rows = []
    for case in cases:
        status, msg = run_one(*case)
        print(f"[{status}] {msg}", flush=True)
        results.append(status)
        rows.append((status, case[0]))
    passed = results.count("PASS")
    skipped = results.count("SKIP")
    failed = results.count("FAIL")
    # Counted before the glossary row is added below: the glossary check always
    # passes, so a run where every case you asked for skipped still ends with
    # passed=1 and used to exit 0. Dylan's report, 2026-11-03: "the word is
    # honest, the exit code isn't." Nothing ran, so nothing was verified.
    passed_cases = passed
    gproblems, gentries = glossary_wire()
    if gproblems:
        failed += 1
        print(f"[FAIL] glossary wiring: {len(gproblems)} problem(s)")
        for p in gproblems:
            print("       " + p)
    else:
        print(f"[PASS] glossary wiring: {gentries} entries, every one names where you meet it")
    declared = sum(1 for c in CASES if c[3])
    undeclared = len(CASES) - declared
    if COUNTS_GATE and undeclared:
        failed += 1
        print(
            f"[FAIL] counts: {undeclared} of {len(CASES)} case(s) declare no "
            "want_counts pattern (repo-wide)"
        )
    print()
    print(f"{passed} passed, {failed} failed, {skipped} skipped, {len(results)} cases")
    # A subset run used to print the repo-wide counts line, so a 14-case run on
    # 2026-12-15 printed "counts: 39 with, 2 without" while 25 of those 39
    # declarations were never exercised. The line now describes the cases that
    # ran; the tree's own number is a separate line, and it says what the run
    # did not touch.
    if len(cases) == len(CASES):
        print(f"counts: {declared} with, {undeclared} without")
    else:
        sel_declared = sum(1 for c in cases if c[3])
        sel_undeclared = len(cases) - sel_declared
        print(f"counts: {sel_declared} with, {sel_undeclared} without")
        print(
            f"counts(tree): {declared} with, {undeclared} without of {len(CASES)}; "
            f"{declared - sel_declared} declaration(s) not exercised by this run"
        )
    # Hashed again after the run. Added 2026-11-05 with the split receipt: a
    # hash taken only at the start describes the tree you meant to run, and a
    # longer run is exactly when someone edits a file in another window. If the
    # bytes moved mid-run, the PASS/FAIL rows describe no single tree and no
    # receipt is printed -- a receipt is a claim about specific bytes.
    prog_after, data_after, prose_after = prog_id(), data_id(), prose_id()
    moved = []
    if prog_after != prog:
        moved.append(f"prog {prog}->{prog_after}")
    if data_after != data:
        moved.append(f"data {data}->{data_after}")
    if prose_after != prose:
        moved.append(f"prose {prose}->{prose_after}")
    if moved:
        print(f"DIRTY: the tree changed during the run ({', '.join(moved)}).")
        print("These rows describe no single tree, so there is no receipt for them. Exit 1.")
        return 1
    # Content equal at both ends does not mean content stood still. A file that
    # was edited and put back leaves the hashes identical and the rows measured
    # against bytes that are not the ones the receipt names.
    sig_after = _sig_tree(watch)
    touched = sorted(
        rel for rel in set(sig) | set(sig_after) if sig.get(rel) != sig_after.get(rel)
    )
    if touched:
        shown = ", ".join(touched[:6]) + (" and %d more" % (len(touched) - 6) if len(touched) > 6 else "")
        print(f"TOUCHED: {len(touched)} file(s) changed on disk during the run ({shown}).")
        print("Their bytes came back, so the hashes above agree -- but some row was measured")
        print("against bytes that were not these. No receipt for this run. Exit 1.")
        return 1
    # A full run has to produce exactly one row per declared case. If it does
    # not, some case was filtered out or swallowed, and rows collected over an
    # incomplete suite describe a suite that is not this one.
    if not picks and len(rows) != man[0]:
        print(f"SHORT: {len(rows)} rows for {man[0]} declared cases. No receipt for this run. Exit 1.")
        return 1
    if want_receipt:
        print(receipt_line(build, src, prog, data, prose, rows, man))
    if failed:
        print("A FAIL means a checked line did not appear, or the case file stopped publishing")
        print("one. Both are docs drift, and both are what this file is for.")
    if skipped:
        print("A SKIP means a dependency is missing, not that the case failed.")
    if not passed_cases and skipped == len(results):
        # Only when it is true. Before 11-08 this printed over a FAIL row and
        # said everything had skipped, which is the same defect as any other
        # printed claim that argues with the line above it.
        print("Nothing was verified: every case you asked for skipped. Exit 1.")
        return 1
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
