#!/usr/bin/env python3
"""crypto_10 (joserico00 Cryptography/hash): what of my retired case file is checkable?

This case is different from the others in this repo. There is no break. There is
a digest I could not reverse, and a case file that says so. Enzo read the two
crypto_10 case files sitting next to each other and asked the right question:
a file named ATTEMPT and a file named FINAL, same room, one with 1.6M candidates
and one with 383M, reads like a story I kept editing until it agreed with me.

So this script separates the part of that case file you can re-run from the part
you are taking my word for. It never claims the second part as evidence.

Run: python3 solvers/hashroom.py
"""
import hashlib
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ART = os.path.join(ROOT, "data", "encoded.txt")


def main():
    raw = open(ART, "rb").read()
    digest = raw.decode().strip()
    print("artifact   : data/encoded.txt, %d bytes on disk" % len(raw))
    print("publishes  : %s" % digest)
    print("64 hex     : %s" % (len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)))
    print("sha256 len : this is a 256-bit digest, so SHA-256 class by length, not by proof")

    # The lists that ARE in this repo. Anyone can re-run exactly this sweep.
    total = 0
    hit = None
    for name in ("words10k.txt", "words_alpha.txt"):
        path = os.path.join(ROOT, "data", name)
        n = 0
        with open(path, "rb") as fh:
            for line in fh:
                w = line.strip()
                if not w:
                    continue
                n += 1
                if hashlib.sha256(w).hexdigest() == digest and hit is None:
                    hit = w
        print("swept      : data/%-16s %8d candidates, hit=%s" % (name, n, hit))
        total += n
    print("reproducible here: %d candidates from committed wordlists, hit=%s" % (total, hit))

    # The lists that are NOT here. Named, counted, and labelled as testimony.
    print("testimony only   : rockyou 14,344,391 + rule mutations + themed vocab, ~430M candidates")
    print("                   no wordlist and no generator is committed, so that number is")
    print("                   not evidence, it is my report. Printing it here is the point.")


if __name__ == "__main__":
    main()
