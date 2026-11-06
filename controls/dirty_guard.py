#!/usr/bin/env python3
"""Check that verify.py's dirty guard can fail.

    python3 controls/dirty_guard.py     # from the repo root

Exit 0 means: a run whose case files change mid-run refuses to print a receipt
and exits 1. Exit 1 means the guard is gone or asleep, and the receipt can
again claim to describe bytes that are not the bytes it ran.

Why this file exists: the dirty check was added to verify.py on 2026-11-05 with
the split receipt, and a check that has only ever been green is not evidence.
This one edits a copy of the repo mid-run on purpose, through the same function
the runner uses, so it cannot depend on timing or on a slow case.

It works in a throwaway copy (tempfile.mkdtemp), never in your working tree.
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

orig = verify.run_one
fired = {"done": False}

def edit_once(*args):
    out = orig(*args)
    if not fired["done"]:
        fired["done"] = True
        target = os.path.join(verify.ROOT, "casefiles", "pwn01_stack_buffer.md")
        with open(target, "a", encoding="utf-8") as fh:
            fh.write("\nmid-run edit, controls/dirty_guard.py\n")
    return out

verify.run_one = edit_once
sys.argv = ["verify.py", "P2 printf", "--receipt"]
sys.exit(verify.main())
'''


def main():
    work = tempfile.mkdtemp(prefix="dirty-guard-")
    try:
        dest = os.path.join(work, "repo")
        shutil.copytree(
            ROOT, dest, ignore=shutil.ignore_patterns(".git", "__pycache__", "controls")
        )
        proc = subprocess.run(
            [sys.executable, "-c", HARNESS],
            cwd=dest,
            capture_output=True,
            text=True,
            timeout=600,
        )
        out = proc.stdout + proc.stderr
        print(out)
        checks = [
            ("says DIRTY", "DIRTY:" in out),
            ("no receipt printed", "receipt:" not in out),
            ("exits 1", proc.returncode == 1),
        ]
        bad = [name for name, ok in checks if not ok]
        for name, ok in checks:
            print(f"[{'PASS' if ok else 'FAIL'}] {name}")
        if bad:
            print(f"CONTROL FAILED: {len(bad)} of {len(checks)} checks. The guard is not doing its job.")
            return 1
        print("CONTROL OK: a mid-run edit blocked the receipt and the exit code said so.")
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
