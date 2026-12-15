#!/usr/bin/env python3
"""Propose a want_counts declaration for every case that has none.

Why this file exists: the repo-wide counts gate can only read cases that
declare a pattern. A declaration has to hold on both sides at once -- the
solver has to print the pattern that many times, AND the case file has to
publish it that many times in its reproduce block (or pasted output, for the
newer shape). Guessing a number writes a claim nobody can check; this runs the
solver and counts the bytes first, then reads the case file the same way
verify.py does.

Output is a proposal, not a patch. Each line says the pattern, the count, and
which side it was measured on. Nothing here is applied automatically.

    python3 controls/counts_propose.py            # every undeclared case
    python3 controls/counts_propose.py S7C51 P2   # only cases whose name matches

Exit 0 always: a case that yields no clean proposal is a finding, not a crash.
"""
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import verify  # noqa: E402

# Markers that repeat once per solved item. If the published box shows fewer
# of them than the solver printed, the reader is being shown a trimmed run.
RECURRING = [
    "  ok   ",
    "  ok  ",
    "ok   ",
    "[+] ",
    "[=] ",
    "match=True",
    "PASS",
]


def doc_section(docfile):
    path = os.path.join(verify.ROOT, docfile)
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    section = verify.reproduce_section(text)
    where = "reproduce block"
    if not section:
        section = verify.fenced_output(text)
        where = "pasted output"
    return section, where


def main(argv):
    picks = argv
    proposed = {}
    for case in verify.CASES:
        name, args, wants, counts, dep = case[:5]
        if counts:
            continue
        if picks and not any(p.lower() in name.lower() for p in picks):
            continue
        if dep and not verify.have(dep):
            print(f"SKIP  {name}: needs {dep}")
            continue
        try:
            proc = subprocess.run(
                [sys.executable] + list(args),
                cwd=verify.ROOT,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=verify.TIMEOUT,
            )
        except subprocess.TimeoutExpired:
            print(f"SKIP  {name}: timed out")
            continue
        out = proc.stdout.decode("utf-8", "replace")
        missing = [w for w in wants if w not in out]
        if proc.returncode != 0 or missing:
            print(f"SKIP  {name}: solver exit {proc.returncode}, "
                  f"{len(missing)} want line(s) missing -- fix that first")
            continue
        docfile = verify.DOCS.get(name)
        if not docfile:
            print(f"SKIP  {name}: no case file mapped")
            continue
        section, where = doc_section(docfile)
        # Candidates: every want line, plus prefixes that recur across lines.
        # A count of 1 on a unique line only says "this line appears once";
        # a count of N on a recurring marker is what catches a box trimmed to
        # fewer lines than the solver printed. Recurring markers win the rank.
        cands = list(dict.fromkeys(list(wants) + RECURRING))
        clean, dirty = [], []
        for w in cands:
            got = len(re.findall(re.escape(w), out))
            if got < 1:
                continue
            doc_got = section.count(w)
            if got == doc_got:
                clean.append((got, w))
            else:
                dirty.append((w, got, doc_got))
        clean.sort(key=lambda t: -t[0])
        print(f"\n{name}  ({docfile}, {where})")
        for n, w in clean:
            print(f"  clean  {n}x {w!r}")
        for w, got, doc_got in dirty:
            print(f"  MISMATCH solver={got}x doc={doc_got}x {w!r}")
        if clean:
            top = clean[0][0]
            keep = [(n, w) for n, w in clean if n == top or any(ch.isdigit() for ch in w)]
            proposed[name] = {w: n for n, w in keep[:4]}
    print("\n--- proposals ---")
    for name, counts in proposed.items():
        print(f"{name!r}: {counts!r},")
    print(f"{len(proposed)} case(s) with at least one clean pattern")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
