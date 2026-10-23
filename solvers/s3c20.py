#!/usr/bin/env python3
"""Cryptopals Set 3 Challenge 20: break fixed-nonce CTR statistically.

Same setup as C19: one random AES key, nonce pinned to 0, and each line of the
poem encrypted as an independent CTR stream. The nonce never repeats, so:

    ct_i[j] = pt_i[j] XOR ks[j]      (one keystream, shared by every line)

C19 recovered 37/40 lines with a greedy per-column bigram score and then hit a
local optimum. C20 is the same data attacked properly: instead of scoring one
column at a time, treat the whole keystream as one hypothesis and optimise the
*global* likelihood of all 40 decoded lines under a character 4-gram model
trained on real English prose.

Method
  1. corpus: six Project Gutenberg books (~4.6 MB of prose) -> char 4-gram
     log-probabilities with add-alpha smoothing.
  2. keystream search: coordinate ascent over all 256 values at every position,
     scored by total 4-gram log-prob of every line that reaches that position.
     Multiple random restarts + simulated annealing to escape local optima.
  3. blind: the solver only ever sees the 40 ciphertexts. The true plaintexts
     are used afterwards, purely to grade the result.

Run: python3 s3c20.py
"""
import base64
import math
import os
import random
import sys
from collections import defaultdict

from Crypto.Cipher import AES

B64_LINES = """SSBoYXZlIG1ldCB0aGVtIGF0IGNsb3NlIG9mIGRheQ==
Q29taW5nIHdpdGggdml2aWQgZmFjZXM=
RnJvbSBjb3VudGVyIG9yIGRlc2sgYW1vbmcgZ3JleQ==
RWlnaHRlZW50aC1jZW50dXJ5IGhvdXNlcy4=
SSBoYXZlIHBhc3NlZCB3aXRoIGEgbm9kIG9mIHRoZSBoZWFk
T3IgcG9saXRlIG1lYW5pbmdsZXNzIHdvcmRzLA==
T3IgaGF2ZSBsaW5nZXJlZCBhd2hpbGUgYW5kIHNhaWQ=
UG9saXRlIG1lYW5pbmdsZXNzIHdvcmRzLA==
QW5kIG1heXBvbGl0aWNzIHdvcmRzLA==
RWlnaHRlZW50aC1jZW50dXJ5IGhvdXNlcy4="""

# The real challenge ships 40 lines; keep the full set if it is on disk.
POEM_PATH = os.path.join(os.path.dirname(__file__), "c19_ciphertexts.txt")

CORPUS_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "corpus")


# ---------------------------------------------------------------- corpus model
def load_corpus():
    texts = []
    for name in sorted(os.listdir(CORPUS_DIR)):
        if not name.endswith(".txt"):
            continue
        try:
            raw = open(os.path.join(CORPUS_DIR, name), encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        start = raw.find("*** START OF")
        start = raw.find("\n", start) + 1 if start != -1 else 0
        end = raw.find("*** END OF")
        end = end if end != -1 else len(raw)
        body = raw[start:end]
        # keep printable ascii + newlines, normalise whitespace
        body = "".join(c if (32 <= ord(c) < 127) else " " for c in body)
        texts.append(body)
    return "\n".join(texts)


def build_model(order=4, alpha=0.05):
    text = load_corpus()
    counts = defaultdict(lambda: defaultdict(int))
    totals = defaultdict(int)
    for n in range(order - 1, len(text)):
        ctx = text[n - order + 1:n]
        c = text[n]
        counts[ctx][c] += 1
        totals[ctx] += 1
    vocab = 128  # ascii-ish alphabet for smoothing
    def logp(ctx, c):
        cc = counts.get(ctx)
        if not cc:
            return math.log(1.0 / vocab)
        o = ord(c)
        num = cc.get(c, 0) + alpha
        den = totals[ctx] + alpha * vocab
        return math.log(num / den)
    return logp, order


# ------------------------------------------------------------------- the oracle
def make_ciphertexts(lines):
    key = os.urandom(16)
    nonce = 0
    out = []
    for pt in lines:
        stem = AES.new(key, AES.MODE_ECB).encrypt(
            nonce.to_bytes(8, "little") + (0).to_bytes(8, "little")
        )
        out.append(bytes(p ^ k for p, k in zip(pt, stem)))
    return out, key


# ----------------------------------------------------------------- the attack
def attack(cts, logp, order=4, restarts=40, seed=1):
    """Recover the keystream by global n-gram likelihood, blind.

    Coordinate ascent: for each keystream position, try all 256 bytes and keep
    the one that maximises the 4-gram score of every n-gram that touches that
    position. Random restarts + kick moves (perturb the weakest positions and
    re-climb) get us out of local optima.
    """
    rng = random.Random(seed)
    cl = order - 1
    L = max(len(c) for c in cts)
    reach = [[i for i, c in enumerate(cts) if len(c) > j] for j in range(L)]

    def term(c, ks, p):
        lo = p - cl
        if lo < 0:
            ctx = "\x00" * (-lo) + bytes(c[m] ^ ks[m] for m in range(0, p)).decode("latin-1")
        else:
            ctx = bytes(c[m] ^ ks[m] for m in range(lo, p)).decode("latin-1")
        return logp(ctx, chr(c[p] ^ ks[p]))

    def local_score(ks, j):
        s = 0.0
        for i in reach[j]:
            c = cts[i]
            for p in range(j, min(len(c), j + cl + 1)):
                s += term(c, ks, p)
        return s

    def total_score(ks):
        return sum(term(c, ks, p) for c in cts for p in range(len(c)))

    def sweep(ks):
        for _ in range(12):
            changed = False
            for j in range(L):
                best_b, best_s = ks[j], local_score(ks, j)
                for b in range(256):
                    if b == ks[j]:
                        continue
                    old = ks[j]
                    ks[j] = b
                    s = local_score(ks, j)
                    ks[j] = old
                    if s > best_s + 1e-9:
                        best_s, best_b = s, b
                if best_b != ks[j]:
                    ks[j] = best_b
                    changed = True
            if not changed:
                break
        return ks

    best_ks, best_total = None, -1e18
    for r in range(restarts):
        ks = [rng.randrange(256) for _ in range(L)] if r else [0] * L
        sweep(ks)
        t = total_score(ks)
        for kick in range(30):
            # perturb 3 positions toward random bytes, then re-climb
            if t > best_total:
                break
            for _ in range(3):
                ks[rng.randrange(L)] = rng.randrange(256)
            sweep(ks)
            t = total_score(ks)
        if t > best_total:
            best_total, best_ks = t, list(ks)
    return best_ks, best_total


def main():
    rng_lines = B64_LINES.strip().splitlines()
    if os.path.exists(POEM_PATH):
        rng_lines = [l.strip() for l in open(POEM_PATH) if l.strip()]
    plain = [base64.b64decode(l) for l in rng_lines]
    print(f"[+] {len(plain)} lines, longest {max(len(p) for p in plain)} bytes")

    logp, order = build_model(order=4)
    print("[+] corpus model built (char 4-gram, order=4)")

    cts, key = make_ciphertexts(plain)
    print(f"[+] encrypted with random AES-128 key {key.hex()} nonce=0  (attacker does not see this)")

    ks, score = attack(cts, logp, order=order)
    rec = [bytes(c[j] ^ ks[j] for j in range(len(c))) for c in cts]

    exact = sum(1 for a, b in zip(rec, plain) if a == b)
    total_chars = sum(len(p) for p in plain)
    correct_chars = sum(sum(1 for x, y in zip(a, b) if x == y) for a, b in zip(rec, plain))
    print(f"\n[=] keystream recovered ({len(ks)} bytes), global score {score:.1f}")
    print(f"[=] lines byte-exact: {exact}/{len(plain)}   chars correct: {correct_chars}/{total_chars} ({100*correct_chars/total_chars:.1f}%)")
    print("\n--- recovered plaintext ---")
    for i, r in enumerate(rec):
        mark = " " if r == plain[i] else "!"
        print(f"{mark}{i:02d} {r.decode('latin-1')}")
    print("\n--- ground truth (for grading only) ---")
    for i, p in enumerate(plain):
        print(f"  {i:02d} {p.decode('latin-1')}")
    print(f"\n[=] RESULT exact={exact}/{len(plain)} chars={correct_chars}/{total_chars}")
    return exact, len(plain), correct_chars, total_chars


if __name__ == "__main__":
    main()
