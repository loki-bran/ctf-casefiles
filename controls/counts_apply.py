#!/usr/bin/env python3
"""Write a want_counts declaration into verify.CASES for cases that have none.

counts_propose.py measures; this applies, and the difference is the point: every
number written here was counted on both sides in the same second, and the edit
is refused unless it lands exactly once.

What gets declared, in this order:
  1. every `wants` line for the case, if the solver prints it exactly once AND
     the case file's reproduce block prints it exactly once (a want the doc also
     quotes in an earlier box is skipped -- pwn02 quotes a three-line fragment in
     section 6 and then the full run in section 7, so '  ok   ' is 9 on the
     solver side and 14 on the doc side, and no single number is honest);
  2. every RECURRING marker from counts_propose, if the two sides agree on its
     count and the count is >= 1.

A case that ends up with an empty dict is reported and left alone. Exit 0 always:
an undeclared case is a finding, not a crash.

    python3 controls/counts_apply.py            # dry run, prints the patch
    python3 controls/counts_apply.py --write    # rewrite verify.py in place
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import verify  # noqa: E402
from controls.counts_propose import RECURRING, doc_section  # noqa: E402

VERIFY = os.path.join(verify.ROOT, "verify.py")


def main(argv):
    write = "--write" in argv
    picks = [a for a in argv if not a.startswith("--")]
    text = open(VERIFY, encoding="utf-8").read()
    applied = {}
    for case in verify.CASES:
        name, args, wants, counts, dep = case[:5]
        if counts:
            continue
        if picks and not any(p.lower() in name.lower() for p in picks):
            continue
        src, info = doc_source(case)
        if src is None:
            print(f"SKIP  {name}: {info}")
            continue
        out = info
        section, where = src
        decl = {}
        for w in wants:
            if out.count(w) == 1 and section.count(w) == 1:
                decl[w] = 1
        for mark in RECURRING:
            a, b = out.count(mark), section.count(mark)
            if a >= 1 and a == b:
                decl[mark] = a
        if not decl:
            print(f"NONE  {name}: no pattern counts the same on both sides")
            continue
        applied[name] = decl
        print(f"{name}  ({where})")
        for k, v in decl.items():
            print(f"    {v}x  {k!r}")

    # apply: locate each case block by its quoted name, then the first '{},' line
    # inside that block, and refuse if the number of candidates is not exactly 1.
    lines = text.split("\n")
    edits = []
    for name, decl in applied.items():
        anchor = f'        "{name}",'
        idxs = [i for i, l in enumerate(lines) if l == anchor]
        if len(idxs) != 1:
            print(f"REFUSED {name}: {len(idxs)} anchor line(s)")
            continue
        i = idxs[0]
        # the tuple ends at the first line that is exactly '    ),' after i
        j = next(k for k in range(i, len(lines)) if lines[k] == "    ),")
        cand = [k for k in range(i, j) if lines[k].strip() in ("{},", "{}")]
        if len(cand) != 1:
            print(f"REFUSED {name}: {len(cand)} empty-count line(s) in block")
            continue
        edits.append((cand[0], decl))

    for k, decl in edits:
        before = lines[k]
        inner = ", ".join(f"{k2!r}: {v2}" for k2, v2 in decl.items())
        lines[k] = "        {" + inner + "},"
        assert lines[k] != before, "edit changed nothing"
        print(f"line {k+1}: {lines[k].strip()}")
    print(f"{len(edits)} of {len(applied)} measured declaration(s) land")
    if write:
        open(VERIFY, "w", encoding="utf-8").write("\n".join(lines))
        print("verify.py rewritten")
    return 0


def doc_source(case):
    """Run the case's solver and find the doc text verify.py compares it to."""
    name, args, wants, _counts, dep = case[:5]
    if dep and not verify.have(dep):
        return None, f"needs {dep}"
    try:
        proc = subprocess.run(
            [sys.executable] + list(args),
            cwd=verify.ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=verify.TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return None, "timed out"
    out = proc.stdout.decode("utf-8", "replace")
    if proc.returncode != 0:
        return None, f"solver exit {proc.returncode}"
    doc = doc_path(name)
    if doc is None:
        return None, "case file not found"
    section, where = doc_section(os.path.relpath(doc, verify.ROOT))
    return (section, where), out


def doc_path(name):
    key = slug(name)
    for fn in sorted(os.listdir(os.path.join(verify.ROOT, "casefiles"))):
        if fn.endswith(".md") and key in fn:
            return os.path.join(verify.ROOT, "casefiles", fn)
    return None


def slug(name):
    return {
        "S1C6 repeating-key XOR": "s1c6",
        "S2C12 ECB byte-at-a-time": "s2c12",
        "S3C17 CBC padding oracle": "s3c17",
        "S3C21 MT19937": "s3c21_mt19937.md",
        "S3C25 MT19937 with the low bit cut": "s3c25",
        "S4C25 CTR edit oracle": "s4c25",
        "S4C26 CTR bitflipping": "s4c26",
        "S4C27 CBC with IV = key": "s4c27",
        "S4C28 SHA-1 length extension": "s4c28",
        "S5C34 DH man in the middle": "s5c34",
        "S5C35 DH parameter injection": "s5c35",
        "S5C39 RSA implemented": "s5c39",
        "S7C50 hashing with CBC-MAC": "s7c50",
        "S7C51 compression ratio": "s7c51",
        "S7C56 RC4 single-byte bias": "s7c56",
        "P2 printf writes into a variable it was only reading": "pwn02",
    }.get(name, name)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
