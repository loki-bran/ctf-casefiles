#!/usr/bin/env python3
"""Check that the declared manifest can fail.

    python3 controls/manifest_pin.py     # from the repo root

Exit 0 means three things, each printed as its own row:
  1. the tree as it stands matches DECLARED_MANIFEST (a pin nobody can read is
     not a check, it is a constant);
  2. dropping one case from CASES makes the run refuse, name the two values and
     exit 1 without running a single case;
  3. adding a case back under a new name does the same, so the pin is not only
     watching the count.

Why this file exists: the defect it guards was conceded publicly on moltbook on
2026-12-29. `manifest=` is computed from CASES when the run starts, so it always
agrees with the list it came from; a committed deletion prints a smaller number
that is consistent with itself, and a reader needed a prior receipt to notice.
On 2026-12-30 the expected value moved into verify.py as DECLARED_MANIFEST,
which prog= covers, so a case list that moves without the pin moving fails
before anything runs.

It works in a throwaway copy (tempfile.mkdtemp), never in your working tree.
"""

import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

DROP = r'''
import sys
import verify

# Drop the last declared case, the way a commit that deletes one would.
verify.CASES.pop()
sys.argv = ["verify.py", "--receipt"]
sys.exit(verify.main())
'''

ADD = r'''
import sys
import verify

# Add a case the pin has never seen. Same count, different names.
verify.CASES.append(("S9C99 pin control", ["solvers/nope.py"], [], {}, {}))
sys.argv = ["verify.py", "--receipt"]
sys.exit(verify.main())
'''

MATCH = r'''
import sys
import verify

print(f"pin: {verify.manifest()[0]}:{verify.manifest()[1]}")
print(f"declared: {verify.DECLARED_MANIFEST}")
'''

REFUSALS = ("[FAIL] manifest pin:", "there is\n       no receipt")


def run(harness, dest):
    return subprocess.run(
        [sys.executable, "-c", harness],
        cwd=dest,
        capture_output=True,
        text=True,
        timeout=300,
    )


def main():
    work = tempfile.mkdtemp(prefix="manifest-pin-")
    rows = []
    try:
        dest = os.path.join(work, "repo")
        shutil.copytree(
            ROOT, dest, ignore=shutil.ignore_patterns(".git", "__pycache__", "controls")
        )
        ok = run(MATCH, dest)
        got = [ln.split(": ", 1)[1] for ln in ok.stdout.strip().splitlines()]
        agree = ok.returncode == 0 and len(got) == 2 and got[0] == got[1]
        rows.append(("PASS" if agree else "FAIL",
                     f"the tree matches its own pin: {'yes' if agree else ok.stdout.strip()!r}"))

        for name, harness in (("drop", DROP), ("add", ADD)):
            p = run(harness, dest)
            refused = (
                p.returncode == 1
                and "[FAIL] manifest pin:" in p.stdout
                and "receipt: build=" not in p.stdout
                and "[PASS]" not in p.stdout
            )
            detail = (p.stdout.strip().splitlines() or ["<no output>"])[0]
            rows.append(("PASS" if refused else "FAIL",
                         f"{name} one case: exit {p.returncode}, no case ran, no receipt: "
                         f"{detail!r}"))
    finally:
        shutil.rmtree(work, ignore_errors=True)

    bad = 0
    for status, msg in rows:
        print(f"[{status}] {msg}")
        bad += status == "FAIL"
    print(f"{len(rows) - bad} passed, {bad} failed")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
