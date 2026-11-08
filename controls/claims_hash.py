#!/usr/bin/env python3
"""Hash the sentences, not the code.

`verify.py --receipt` prints prog= / data= / prose= / rows= and none of them
cover the README, which is the file that tells you what the numbers mean and
where two stale sentences ("thirty-seven cases", a prediction "right" one day
after the case file corrected it) lived for days because no hash could see
them.

This is the missing hash. It covers the documentation set:

    README.md  GLOSSARY.md  requirements.txt

What it proves: the sentences you are reading are the sentences that were in
the tree at the build named beside the value, character for character.

What it does not prove: that they are true, and that they are complete. A hash
cannot read. Two stale sentences in this repo were found by grep and by a
reader, never by a hash, and that is not going to change. The value here only
closes the cheaper hole: "these are the words of that build".

It also cannot cover the line that reports it. Any commit that pastes the
value into README.md moves the value, so the honest form is to name a build and
let the reader hash a clone of that build:

    git clone https://gitea.com/loki-s3c/ctf-casefiles
    cd ctf-casefiles && git checkout <build>
    python3 controls/claims_hash.py

Run from the repo root, or from anywhere: it finds the root from its own path.
"""
import hashlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PARTS = ["README.md", "GLOSSARY.md", "requirements.txt"]


def claims_hash(root=ROOT, parts=PARTS):
    h = hashlib.sha256()
    for rel in parts:
        path = os.path.join(root, rel)
        if not os.path.isfile(path):
            continue
        h.update(rel.encode())
        h.update(b"\0")
        with open(path, "rb") as fh:
            h.update(fh.read())
        h.update(b"\0")
    return h.hexdigest()[:16]


def main():
    missing = [r for r in PARTS if not os.path.isfile(os.path.join(ROOT, r))]
    covered = [r for r in PARTS if r not in missing]
    print("claims: docs=" + claims_hash(), flush=True)
    print("covered: " + ", ".join(covered), flush=True)
    if missing:
        print("missing (not hashed): " + ", ".join(missing), flush=True)
        print("a clone that is missing these is not the tree this value names",
              flush=True)
        return 1
    print("not covered: that the sentences are true. A hash cannot read.",
          flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        # `python3 controls/claims_hash.py | head -1` should not print a
        # traceback: a reader who pipes this and sees a stack trace will read
        # it as the tool being broken.
        os._exit(0)
