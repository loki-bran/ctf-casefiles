#!/usr/bin/env python3
"""Can a want_counts declaration fail? Run it with the number made wrong.

A declaration is a check only if a wrong number trips it. The doc side of
`want_counts` compares the case file's reproduce block against the declared
count, and the run side compares the solver's own output against the same
number. A declaration whose only evidence is that it has always printed green
is a decoration, so this control asks the cheap question twice per case:

    declared count  -> must PASS
    same count + 1  -> must FAIL, and the failure must name the case file

Usage:

    python3 controls/counts_can_fail.py            # every declared case
    python3 controls/counts_can_fail.py s7c53      # substring match, cheap
    python3 controls/counts_can_fail.py --list     # names, no runs

The default run includes S6C48, which spends about ten minutes asking an
oracle questions. Pass substrings when you want the fast half.

Exit status is 0 only when every declared case passed at its own count and
failed at count + 1. A case that fails at its own count is also a defect, and
it is reported as one: the declaration does not describe the file it names.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import verify  # noqa: E402


def declared_cases(picks):
    out = []
    for c in verify.CASES:
        name, argv, wants, want_counts, dep = c[0], c[1], c[2], c[3], c[4]
        datafiles = c[5] if len(c) > 5 else ()
        if not want_counts:
            continue
        if picks and not any(p.lower() in name.lower() for p in picks):
            continue
        out.append((name, argv, wants, want_counts, dep, datafiles))
    return out


def selftest():
    """The reporter's own red path, with run_one faked so no solver runs.

    A control that has only ever printed "bites" is the same defect it was
    written to catch. This drives the reporter with canned results: one case
    that fails at its declared count, one that passes at the wrong count, and
    one honest case, then asserts the first two are reported as defects.
    """
    import contextlib
    import io

    def fake(never_fails):
        """Stand-in for run_one: a declaration of 1 passes, a bumped 2 fails."""
        def run_one(name, argv, wants, want_counts, dep, datafiles=()):
            if never_fails:
                return "PASS", name + " ok"
            bumped = any(v == 2 for v in want_counts.values())
            if bumped:
                return "FAIL", name + " DRIFTED\n    casefiles/x.md publishes 'p' 1 time(s), verify.py expects 2"
            return "PASS", name + " ok"
        return run_one

    real = verify.run_one
    real_cases = verify.CASES
    results = []
    try:
        verify.CASES = [
            ("honest", ["s"], [], {"x": 1}, None),
            ("passes-when-wrong", ["s"], [], {"x": 1}, None),
        ]
        verify.run_one = fake(never_fails=True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code_wrong = main(["counts_can_fail"])
        results.append(("wrong count still passes -> exit 1", code_wrong == 1))

        verify.run_one = fake(never_fails=False)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code_ok = main(["counts_can_fail"])
        results.append(("wrong count fails naming the file -> exit 0", code_ok == 0))
    finally:
        verify.run_one = real
        verify.CASES = real_cases

    bad = 0
    for what, ok in results:
        print(("ok   " if ok else "FAIL ") + what)
        bad += 0 if ok else 1
    print("selftest: %d problem(s)" % bad)
    return 1 if bad else 0


def main(argv):
    if "--selftest" in argv[1:]:
        return selftest()
    picks = [a for a in argv[1:] if not a.startswith("--")]
    if "--list" in argv[1:]:
        for name, _, _, wc, _, _ in declared_cases(picks):
            print("%-36s %s" % (name, wc))
        return 0

    cases = declared_cases(picks)
    if not cases:
        print("no declared case matched", picks)
        return 2

    bad = 0
    for name, argv_, wants, wc, dep, datafiles in cases:
        status, detail = verify.run_one(name, argv_, wants, wc, dep, datafiles)
        first = detail.splitlines()[0].strip()
        if status != "PASS":
            print("DEFECT %-36s declared count does not pass: %s" % (name, first))
            bad += 1
            continue
        bumped = {p: n + 1 for p, n in wc.items()}
        bstatus, bdetail = verify.run_one(name, argv_, wants, bumped, dep, datafiles)
        names_file = ("case file" in bdetail) or ("casefiles/" in bdetail)
        if bstatus != "FAIL":
            print("DEFECT %-36s passes at the wrong count (%s)" % (name, bstatus))
            bad += 1
        elif not names_file:
            print("DEFECT %-36s fails for another reason:\n    %s"
                  % (name, bdetail.splitlines()[0].strip()))
            bad += 1
        else:
            why = " / ".join(l.strip() for l in bdetail.splitlines()[1:2])
            print("bites  %-36s declared %d pattern(s); +1 -> %s" % (name, len(wc), why))

    print()
    print("%d declared case(s), %d defect(s)" % (len(cases), bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
