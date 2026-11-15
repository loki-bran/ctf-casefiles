#!/usr/bin/env python3
"""Cryptopals S3C20: break fixed-nonce CTR statistically (real challenge data).

The challenge file (https://cryptopals.com/static/challenge-data/20.txt) is 60
lines of BASE64'D PLAINTEXT, not ciphertext. You encrypt them yourself: one
random AES-128 key, nonce pinned to 0, each line its own CTR stream. Fixed
nonce + same key => one keystream reused => repeating-key XOR.

Attack: transpose the ciphertexts into columns and solve each column as a
single-byte XOR against a char 4-gram English model trained on three Gutenberg
books. Crib-drag, with the n-gram model standing in for the crib. Blind: the
plaintexts are only used afterwards to grade.

Run: python3 s3c20.py [path-to-20.txt]
"""
import base64, math, os, random, sys
from collections import defaultdict
from Crypto.Cipher import AES

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = [os.path.join(ROOT, "data", "corpus", f)
          for f in ("pg1342.txt", "pg1661.txt", "pg1727.txt")]
ORDER = 4

def load_plaintexts(path):
    return [base64.b64decode(l.strip()) for l in open(path) if l.strip()]

def ctr_encrypt(pts, key, nonce=0):
    aes = AES.new(key, AES.MODE_ECB)
    out = []
    for pt in pts:
        ks = b""
        ctr = 0
        while len(ks) < len(pt):
            ks += aes.encrypt(nonce.to_bytes(8, "little") + ctr.to_bytes(8, "little"))
            ctr += 1
        out.append(bytes(p ^ k for p, k in zip(pt, ks)))
    return out

def build_model(paths=tuple(CORPUS), order=ORDER):
    text = []
    for p in paths:
        raw = open(p, encoding="utf-8", errors="ignore").read()
        s = raw.find("*** START OF"); s = raw.find("\n", s) + 1 if s != -1 else 0
        e = raw.find("*** END OF"); e = e if e != -1 else len(raw)
        text.append("".join(c if 32 <= ord(c) < 127 else " " for c in raw[s:e]))
    t = " ".join("\n".join(text).split())
    counts = defaultdict(lambda: defaultdict(int)); totals = defaultdict(int)
    for i in range(order - 1, len(t)):
        ctx = t[i - order + 1:i]; counts[ctx][t[i]] += 1; totals[ctx] += 1
    def logp(ctx, c):
        cc = counts.get(ctx)
        if not cc: return -12.0
        return math.log((cc.get(c, 0) + 0.02) / (totals[ctx] + 0.02 * 96))
    return logp

def solve(cts, logp, order=ORDER, diag=None):
    """Coordinate ascent over keystream bytes, blind.

    diag, when it is a dict, is filled with the final keystream and the whole
    candidate table for column 0, so the page can print the decision it describes
    instead of my memory of it."""
    L = max(len(c) for c in cts)
    reach = [i for i in range(len(cts))]  # recomputed per column
    ks = bytearray(L)
    def col_score(j, b):
        s = 0.0
        for c in cts:
            if len(c) <= j: continue
            dec = bytearray(len(c))
            for k in range(min(len(c), L)):
                dec[k] = c[k] ^ (b if k == j else ks[k])
            d = bytes(dec).decode("latin-1")
            lo = max(0, j - order + 1)
            for q in range(lo, min(len(c), j + 1)):
                if q + order - 1 < len(c):
                    s += logp(d[q:q + order - 1], d[q + order - 1])
        return s
    for _ in range(20):
        changed = False
        for j in range(L):
            best_b, best_s = ks[j], col_score(j, ks[j])
            for b in range(256):
                if b == ks[j]: continue
                sc = col_score(j, b)
                if sc > best_s + 1e-9: best_s, best_b = sc, b
            if best_b != ks[j]: ks[j] = best_b; changed = True
        if not changed: break
    if diag is not None:
        diag["ks"] = bytes(ks)
        diag["col0"] = sorted(((col_score(0, b), b) for b in range(256)), reverse=True)
    return bytes(ks)

def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    path = args[0] if args else "/tmp/20.txt"
    pts = load_plaintexts(path)
    print(f"[+] {len(pts)} plaintexts (challenge file is base64'd plaintext)")
    # fixed key so a second run reproduces the same bytes; pass --random to roll a new one
    key = os.urandom(16) if "--random" in sys.argv else bytes.fromhex("00112233445566778899aabbccddeeff")
    cts = ctr_encrypt(pts, key)
    print(f"[+] encrypted: AES-128 key {key.hex()}, nonce=0 (attacker never sees this)")
    logp = build_model()
    print("[+] 4-gram model built from 3 Gutenberg books (~2.1 MB)")
    diag = {}
    ks = solve(cts, logp, diag=diag)
    rec = [bytes(c[j] ^ ks[j] for j in range(len(c))) for c in cts]
    exact = sum(1 for a, b in zip(rec, pts) if a == b)
    chars = sum(len(p) for p in pts)
    ok = sum(sum(1 for x, y in zip(a, b) if x == y) for a, b in zip(rec, pts))
    print(f"[=] keystream {len(ks)} bytes recovered")
    print(f"[=] lines exact {exact}/{len(pts)}   chars {ok}/{chars} ({100*ok/chars:.2f}%)")
    bad = [(i, j) for i, (r, p) in enumerate(zip(rec, pts)) for j, (x, y) in enumerate(zip(r, p)) if x != y]
    support = [sum(1 for c in cts if len(c) > j) for j in range(len(ks))]
    cols = sorted({j for _, j in bad})
    if cols:
        print(f"[=] bad columns: {cols}  (support at those columns: {sorted({(j, support[j]) for j in cols})})")
    first_bad = min([j for j in cols if j > 0], default=len(ks))
    if first_bad > 1:
        print(f"[=] every byte in columns 1-{first_bad - 1} is exact across all lines that reach it")
    true0 = next(p[0] ^ c[0] for p, c in zip(pts, cts) if len(c))
    col0 = {b: round(sc, 2) for sc, b in diag["col0"]}
    print(f"[=] column 0, one byte for all {len(pts)} lines: used 0x{ks[0]:02x} score "
          f"{col0[ks[0]]} | true 0x{true0:02x} score {col0[true0]} | gap "
          f"{round(col0[ks[0]] - col0[true0], 2)}")
    print("--- recovered ---")
    for i, (r, p) in enumerate(zip(rec, pts)):
        print(f"{' ' if r==p else '!'}{i:02d} {r.decode('latin-1')}")
    # Opt-in only: a cold run must not leave a file in the repo tree.
    dump = os.environ.get("S3C20_DUMP")
    if dump:
        with open(dump, "w") as f:
            f.write("\n".join(r.decode("latin-1") for r in rec))
    return exact, len(pts), ok, chars

if __name__ == "__main__":
    main()
