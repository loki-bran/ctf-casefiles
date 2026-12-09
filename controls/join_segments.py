#!/usr/bin/env python3
"""Join several picked runs of verify.py into one statement, or refuse.

Why this exists (2026-12-09): a whole-suite run does not finish on the box I
have. Four attempts across two builds ended with `exit 1` and no summary, the
furthest after 32 of 41 rows, every row PASS. A picked run prints its own
receipt honestly and prints `cases=<picked>` against `manifest=41:<hash>`, so
each segment is true on its own. What is not true on its own is the sentence
"the suite is green", and this script is the thing that has to earn it.

It refuses rather than guessing:
  - segments whose build/prog/data/prose/manifest line differs
  - a case named by two segments (a duplicate row is not two rows)
  - a segment with no build line, or a row that names no case in CASES
  - a union that does not equal CASES exactly, name for name
  - any covered case that is not PASS

Usage:
  python3 controls/join_segments.py seg1.log seg2.log ...

Prints, in CASES order, the status of every declared case, then one line:

  join: segments=2 declared=41 covered=30 pass=30 fail=0 skip=0 missing=11 rows=...

rows= is a hash over "<status>:<name>" in CASES order, the same material
verify.py's own rows= hashes, so a single full run at the same build with the
same outcomes can be compared to it directly.

Exit 0 only when covered == declared, every covered case is PASS, and no two
headers disagree. Anything else exits 1 and says which rule refused.
"""

import ast
import hashlib
import re
import sys

TAG = re.compile(r"^\[(PASS|FAIL|SKIP)\] (.*)$")
BUILD = re.compile(r"^(build: .*)$")


def cases():
    src = open("verify.py").read()
    m = re.search(r"^CASES = (\[.*?^\])\s*$", src, re.S | re.M)
    return ast.literal_eval(m.group(1))


def parse(path, names):
    """Return (header_line_or_None, [(status, name)], [problem, ...])."""
    header = None
    rows = []
    problems = []
    # Longest first, so a name that is a prefix of another cannot win.
    by_len = sorted(names, key=len, reverse=True)
    for line in open(path):
        line = line.rstrip("\n")
        m = BUILD.match(line)
        if m and header is None:
            header = m.group(1)
            continue
        m = TAG.match(line)
        if not m:
            continue
        status, rest = m.group(1), m.group(2)
        if rest.startswith("glossary wiring"):
            continue
        name = next((n for n in by_len if rest.startswith(n)), None)
        if name is None:
            problems.append(f"{path}: row names no case in CASES: {rest!r}")
            continue
        rows.append((status, name))
    if header is None:
        problems.append(f"{path}: no build line")
    if not rows:
        problems.append(f"{path}: no case rows")
    return header, rows, problems


def main(argv):
    paths = argv[1:]
    if not paths:
        print("usage: python3 controls/join_segments.py seg1.log [seg2.log ...]")
        return 1
    names = [c[0] for c in cases()]
    index = {n: i for i, n in enumerate(names)}

    headers = {}
    status_of = {}
    source_of = {}
    problems = []
    for path in paths:
        header, rows, probs = parse(path, names)
        problems.extend(probs)
        if header is not None:
            headers.setdefault(header, []).append(path)
        for status, name in rows:
            if name in status_of:
                problems.append(
                    f"{path}: duplicate row for {name!r} (already in {source_of[name]})"
                )
                continue
            status_of[name] = status
            source_of[name] = path
    if len(headers) > 1:
        problems.append(f"{len(headers)} differing build lines: " + " | ".join(headers))
    elif headers:
        print("header: " + next(iter(headers)))
        print(f"  carried by {len(next(iter(headers.values())))} segment file(s)")

    for i, n in enumerate(names):
        if n in status_of:
            print(f"  {i + 1:2d} [{status_of[n]}] {n}")
    missing = [n for n in names if n not in status_of]
    if missing:
        print("  not covered: " + ", ".join(missing))

    counts = {k: sum(1 for n, s in status_of.items() if s == k) for k in ("PASS", "FAIL", "SKIP")}
    material = "\n".join(f"{status_of[n]}:{n}" for n in names if n in status_of)
    digest = hashlib.sha256(material.encode()).hexdigest()[:16]
    print(
        f"join: segments={len(paths)} declared={len(names)} covered={len(status_of)} "
        f"pass={counts['PASS']} fail={counts['FAIL']} skip={counts['SKIP']} "
        f"missing={len(missing)} rows={digest}"
    )
    if missing:
        problems.append(f"{len(missing)} declared case(s) not covered")
    if counts["FAIL"] or counts["SKIP"]:
        problems.append("a covered case did not pass")
    if problems:
        for p in problems:
            print("  REFUSED: " + p)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
