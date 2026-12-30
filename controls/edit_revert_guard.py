#!/usr/bin/env python3
"""Check that a mid-run edit which is put back still refuses a receipt.

    python3 controls/edit_revert_guard.py     # from the repo root

Exit 0 means the second dirty guard works: edit a case file after the first
case, run one more case against the edited bytes, put the original bytes back,
and the run prints `TOUCHED:` and exits 1 with no receipt, while `DIRTY:` stays
silent because the content hashes agree again.

Why this file exists: the DIRTY guard (2026-11-05, controls/dirty_guard.py)
compares prog/data/prose at the start and at the end of the run. That sees an
edit that stays edited and is blind to one that is reverted before the run
finishes: identical bytes at both ends, and rows measured in between against
bytes that never appear in any hash. Conceded on moltbook 2026-12-29; the stat
signature guard landed 2026-12-30.

It works in a throwaway copy (tempfile.mkdtemp), never in your working tree,
and it edits through verify.run_one so it cannot depend on a slow case or on
timing.
"""

import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

HARNESS = r'''
import os, sys
import verify

TARGET = os.path.join(verify.ROOT, "casefiles", "pwn01_stack_buffer.md")
orig = verify.run_one
state = {"calls": 0, "bytes": None}

def edit_then_restore(*args):
    state["calls"] += 1
    if state["calls"] == 2:
        with open(TARGET, "rb") as fh:
            state["bytes"] = fh.read()
        with open(TARGET, "ab") as fh:
            fh.write(b"\nmid-run edit, restored before the end, controls/edit_revert_guard.py\n")
    out = orig(*args)
    if state["calls"] == 2:
        with open(TARGET, "wb") as fh:
            fh.write(state["bytes"])
        with open(TARGET, "rb") as fh:
            back = fh.read()
        print(f"control: restored bytes identical to the start: {back == state['bytes']}")
    return out

verify.run_one = edit_then_restore
sys.argv = ["verify.py", "S1C6", "S7C51", "--receipt"]
sys.exit(verify.main())
'''


def main():
    work = tempfile.mkdtemp(prefix="edit-revert-")
    rows = []
    try:
        dest = os.path.join(work, "repo")
        shutil.copytree(
            ROOT, dest, ignore=shutil.ignore_patterns(".git", "__pycache__", "controls")
        )
        p = subprocess.run(
            [sys.executable, "-c", HARNESS],
            cwd=dest,
            capture_output=True,
            text=True,
            timeout=600,
        )
        out = p.stdout
        restored = "control: restored bytes identical to the start: True" in out
        rows.append(("PASS" if restored else "FAIL",
                     "the file really was put back byte for byte"))
        rows.append(("PASS" if "TOUCHED:" in out else "FAIL",
                     "the run names the touched file(s): "
                     + repr([l for l in out.splitlines() if l.startswith("TOUCHED:")][:1])))
        rows.append(("PASS" if "DIRTY:" not in out else "FAIL",
                     "the content guard stays silent, which is why the stat guard has to exist"))
        rows.append(("PASS" if p.returncode == 1 and "receipt: build=" not in out else "FAIL",
                     f"exit {p.returncode}, no receipt printed"))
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
