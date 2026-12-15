#!/usr/bin/env python3
"""What does verify.py count as "published output" in a newer-shape file?

The doc half of a want_counts declaration counts occurrences in one slice of a
case file. Until 2026-12-15 that slice was the `## Reproduce this` block, and a
file without that heading could not declare at all. Newer-shape files paste
their run per step instead, so the slice is now every fenced output line, and
that slice has to exclude three things that look like output and are not:

    a heredoc body      a program under `$ python3 - <<'PY'` is code, not a run
    a `c`-tagged box    the target's source quoted, not something this repo ran
    prose               a sentence about output is a claim, not evidence

Each exclusion is a way a count could be inflated by text the run never
printed, so each one gets a line in the fixture and a FAIL line of its own.
Same rule as everywhere else here: a check that cannot see the mistake it
exists to catch is decoration. `--prove` runs the same checks against a
deliberately naive slicer (every fenced line, nothing excluded) and requires
them to go red, so the green run above is not a claim about itself.

    python3 controls/doc_slice_selftest.py           # expect 0 defects
    python3 controls/doc_slice_selftest.py --prove   # expect the naive slicer caught

Exit 0 when the real slicer is clean and (with --prove) the naive one is caught.
Nothing here runs a solver or touches the network.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import verify  # noqa: E402

FIXTURE = """# fixture

Prose that says ok once, and is not output.

```
$ python3 - <<'PY'
print("ok from the program body")
PY
ok from the run
ok from the run again
```

```c
/* ok inside the target's source */
```

```
ok in a plain output box
```

## A note that mentions `## Reproduce this` in backticks
"""


def naive(text):
    """Every fenced line, nothing excluded. The mistake this file exists for."""
    keep = []
    infence = False
    for line in text.splitlines():
        if line.startswith("```"):
            infence = not infence
            continue
        if infence:
            keep.append(line)
    return "\n".join(keep)


def checks(slicer):
    """Run the exclusions against one slicer. Returns the defect count."""
    bad = 0
    out = slicer(FIXTURE)
    got = out.count("ok")
    # expected: two lines from the run, one from the plain output box. The
    # heredoc body, the c-tagged source and the prose must all be gone.
    if got == 3:
        print("ok    counts 3 'ok', the run and the plain box only")
    else:
        bad += 1
        print("FAIL  counted %d 'ok', expected 3" % got)
    for needle, why in (
        ("ok from the program body", "heredoc body"),
        ("ok inside the target's source", "c-tagged source"),
        ("ok once", "prose"),
    ):
        if needle in out:
            bad += 1
            print("FAIL  %s leaked into the counted slice" % why)
        else:
            print("ok    %s excluded" % why)
    return bad


def main(argv):
    print("real slicer (verify.fenced_output):")
    bad = checks(verify.fenced_output)

    # The heading search is anchored to a line start. A file that only mentions
    # the phrase in a sentence has no reproduce block, and an unanchored find()
    # used to hand back the tail of the page as one.
    sec = verify.reproduce_section(FIXTURE)
    if sec == "":
        print("ok    a backticked mention is not a reproduce block")
    else:
        bad += 1
        print("FAIL  reproduce_section returned %d chars from a mention" % len(sec))

    real = "# t\n\nprose\n\n## Reproduce this\n\ncounted line\n\n## Next\n\nnot counted\n"
    sec = verify.reproduce_section(real)
    if "counted line" in sec and "not counted" not in sec:
        print("ok    a real heading still ends at the next H2")
    else:
        bad += 1
        print("FAIL  heading slice wrong: %r" % sec)

    print()
    print("%d defect(s)" % bad)
    if "--prove" not in argv:
        return 1 if bad else 0

    print()
    print("naive slicer (every fenced line) -- the checks must go red:")
    caught = checks(naive)
    # Three is the ceiling for this one, not a number I picked: a slicer that
    # keeps all fenced lines already excludes prose, so only the heredoc and
    # c-tagged leaks can fire from it.
    if caught < 3:
        print()
        print("FAIL  the naive slicer survived %d defect(s); these checks cannot fail" % caught)
        return 1
    print()
    print("ok    the naive slicer is caught (%d defect(s))" % caught)

    print()
    print("whole file as one slice -- the prose check must go red too:")
    caught2 = checks(lambda t: t)
    if caught2 < 4:
        print()
        print("FAIL  the prose check survived the whole file (%d defect(s))" % caught2)
        return 1
    print()
    print("ok    every exclusion has a slicer it catches (%d defect(s)); the green above is a check" % caught2)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
