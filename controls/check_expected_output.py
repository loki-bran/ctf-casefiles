#!/usr/bin/env python3
"""Check that every command block in casefiles/ ships with something to check it against.

    python3 controls/check_expected_output.py     # from the repo root, exit 0 = pass

A command block is a fenced block whose every non-comment line is a command.
Each one needs one of:
  * the next fence is an output block (at least one line that is not a command),
  * the command and its output are in the same fence (the output lines make it
    not command-only, so it never gets flagged),
  * prose within 800 characters after the block says Expected / prints / output.

This file exists because the repo carried the claim "16 command blocks with no
expected output under them" and nobody had counted it since. A count that was
measured once and quoted forever is a stale line, so the count is now authored
by a file a reader can run. It carries its own positive control: if the
detector cannot see a deliberately broken block, the run fails instead of
printing 0 and looking clean.

Measured 2026-11-08 at this tree: 0 gaps across 58 case files.
"""

import glob
import re
import sys

CMD_BINS = {
    "python3", "python", "pip", "gcc", "g++", "curl", "openssl", "xxd", "nm",
    "objdump", "strings", "file", "grep", "cat", "ls", "echo", "cd", "make",
    "git", "unzip", "binwalk", "exiftool", "nc", "printf", "readelf", "ldd",
    "sudo", "chmod", "tar", "diff", "head", "tail", "wc", "sha256sum", "rm",
}

FENCE = re.compile(r"```(\w*)\n(.*?)```", re.S)
PROMISE = re.compile(r"Expected|prints|output")


def is_command(line: str) -> bool:
    line = line.strip()
    if not line or line.startswith("#"):
        return False
    if line.startswith("$"):
        return True
    toks = line.split()
    head = toks[0].lstrip("$")
    return head in CMD_BINS and len(toks) > 1


def gaps_in(text: str):
    """Return (first line, line count) for every command-only block with no expectation."""
    fences = [(m.group(1), m.group(2), m.start(2), m.end(2)) for m in FENCE.finditer(text)]
    out = []
    for i, (lang, body, start, end) in enumerate(fences):
        lines = [l for l in body.strip("\n").splitlines() if l.strip()]
        if not lines:
            continue
        if not all(is_command(l) for l in lines):
            continue  # the block already carries its own output
        nxt = fences[i + 1] if i + 1 < len(fences) else None
        if nxt and nxt[1].strip():
            nxt_lines = [l for l in nxt[1].strip().splitlines() if l.strip()]
            if nxt_lines and not all(is_command(l) for l in nxt_lines):
                continue  # next fence is output
        if PROMISE.search(text[end:end + 800]):
            continue
        out.append((lines[0][:90], len(lines)))
    return out


def main() -> int:
    # Positive control first: the detector must be able to fail.
    broken = "# c\n```\npython3 solvers/nope.py\n```\nThen nothing at all.\n"
    if not gaps_in(broken):
        print("FAIL: the detector cannot see a block that has no output. Not evidence.")
        return 1

    files = sorted(glob.glob("casefiles/*.md"))
    if not files:
        print("FAIL: no case files found. Are you in the repo root?")
        return 1

    total = 0
    for f in files:
        for first, n in gaps_in(open(f, errors="replace").read()):
            total += 1
            print(f"MISSING  {f}: {n} line(s) starting {first!r}")

    print(f"{len(files)} case files scanned, {total} command block(s) with no expectation")
    return 0 if total == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
