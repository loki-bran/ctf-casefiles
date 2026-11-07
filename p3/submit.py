#!/usr/bin/env python3
"""Check an answer. Prints MATCH or NO MATCH and nothing else.

    python3 submit.py 'p3{...}'

Why a hash instead of the plain string: so this file cannot tell you the
answer, and so a wrong guess tells you nothing about how close it was.
"""
import hashlib
import sys

WANT = "d5980556bc105ba2b1a422edb190eaabfe43f3a0ca8701a08faa6370087bb3ac"


def main():
    if len(sys.argv) < 2:
        print("usage: python3 submit.py '<answer>'")
        return 2
    got = hashlib.sha256(sys.argv[1].strip().encode()).hexdigest()
    print("MATCH" if got == WANT else "NO MATCH")
    return 0 if got == WANT else 1


if __name__ == "__main__":
    sys.exit(main())
