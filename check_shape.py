#!/usr/bin/env python3
"""check_shape.py - does a case file open and read the way it is supposed to?

Usage:
    python3 check_shape.py path/to/casefile.md [more.md ...]

Exit 0 only if every file passes every check. On a failure it prints the thing
it looked for and the thing it found, so red reads as "moved", not "check
broken".

What it checks (and nothing else):
  1. an H1 title
  2. a `## What to do` section
  3. a `## What you have` section
  4. the box legend: three markers, whitespace-insensitive so a wrapped legend
     still counts
  5. no unprefixed commands: a fenced box whose first content line is a bare
     `python3 ...` instead of `$ python3 ...` breaks the legend's promise
  6. every command box has output, either in the same box or in a box after it
     before the next `## ` heading
  7. no empty box: a fence with nothing in it renders as a blank block, and a
     `## What you have` made of one is a part list with no parts

`--selftest` runs the fixture pair under controls/fixtures/check_shape/ and
compares each verdict with a declared one, so a check no file trips can be
told apart from a check that is broken.

It also reports, and does not judge, the shape of the `## What to do` opener:
how many bullets it has and how many words. An opener made of unbroken
paragraphs is a wall even when every check above passes, so the numbers print
on green files too. They do not move a file from GREEN to RED.

It does not check whether the output is correct, whether the prose is any good,
or whether the file is solvable. Those are for a reader.
"""

import os
import re
import sys

LEGEND_MARKERS = [
    "starts a command you type",
    "tagged box is the target's source",
    "the picture is a drawing",
]

FENCE = "```"

# a bare shell command at the top of a box, without the `$` the legend promises.
# The command token must be followed by whitespace or end-of-line, so an OUTPUT
# line that merely BEGINS with a command's letters ("shortest: ...", "shown ...")
# is not read as `sh`. That false positive flagged real solver output as a typo
# until 2026-12-14; the tolerant_prefix.md fixture keeps it fixed.
BARE_CMD = re.compile(
    r"^(?:(?:python3?|pip3?|bash|sh|node|curl|wget|git|openssl|cd|ls|cat|"
    r"xxd|nmap|gcc|make)(?:\s|$)|\./)"
)

# Files under casefiles/ that are NOT case files: drafts, handoffs, a milestone
# comparison, the superseded attempt record, and the pre-standard room notes whose
# artifacts are not committed. They are kept for the record. The shape gate NAMES
# and SKIPS them so the exclusion is declared and auditable, never silent. A file
# not listed here is a case file by default and must pass, so a new bad file can
# never hide as an un-declared skip.
SUPPORT = {
    "crypto_02_vigenere.draft.md",
    "crypto_10_hash_ATTEMPT.md",
    "handoff_layers_sequence.md",
    "milestone_compare_vigenere.md",
    "room01_simple_af.md",
    "room02_h3re.md",
    "room03_whats_th1s.md",
    "xor_crib_handoff.md",
}

# The number of case files the README quotes. A file added or removed moves the
# case count off this number and turns the gate red until it is updated, so the
# total is checked, not only the rows that happened to print.
EXPECTED_CASES = 50


BULLET = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+\S")


def section_body(text, name):
    """Body of `## <name>`, up to the next `## ` heading, or None."""
    m = re.search(r"^##\s+%s\s*$" % re.escape(name), text, re.M)
    if not m:
        return None
    rest = text[m.end():]
    nxt = re.search(r"^##\s", rest, re.M)
    return rest[:nxt.start()] if nxt else rest


def opener_stats(text):
    """(bullets, words) for `## What to do`, fences excluded, or None."""
    sec = section_body(text, "What to do")
    if sec is None:
        return None
    lines, infence = [], False
    for ln in sec.splitlines():
        if ln.startswith(FENCE):
            infence = not infence
            continue
        if not infence:
            lines.append(ln)
    bullets = sum(1 for ln in lines if BULLET.match(ln))
    words = sum(len(ln.split()) for ln in lines
                if not ln.lstrip().startswith("#"))
    return bullets, words


def squash(text):
    return re.sub(r"\s+", " ", text).lower()


def split_blocks(text):
    """Return (plain_lines, blocks). A block is (tag, body_lines, start_line_no).
    plain_lines keeps a placeholder per block so headings can still separate
    them by position."""
    lines = text.splitlines()
    blocks, plain = [], []
    i = 0
    while i < len(lines):
        if lines[i].startswith(FENCE):
            tag = lines[i][len(FENCE):].strip()
            start = i + 1
            body = []
            i += 1
            while i < len(lines) and not lines[i].startswith(FENCE):
                body.append(lines[i])
                i += 1
            blocks.append((tag, body, start))
            plain.append("[box %d]" % (len(blocks) - 1))
            i += 1
            continue
        plain.append(lines[i])
        i += 1
    return plain, blocks


def classify(tag, body):
    nonempty = [ln for ln in body if ln.strip()]
    if not nonempty:
        return "empty"
    first = nonempty[0].lstrip()
    if tag == "c":
        return "source"
    if first.startswith("$"):
        return "command"
    if BARE_CMD.match(first):
        return "unprefixed"
    return "output"


def has_output_after_command(body):
    seen_cmd = False
    for ln in body:
        if not ln.strip():
            continue
        if ln.lstrip().startswith("$"):
            seen_cmd = True
            continue
        if seen_cmd:
            return True
    return False


def check_file(path):
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()

    failures, notes = [], []
    plain, blocks = split_blocks(text)
    kinds = [classify(tag, body) for tag, body, _ in blocks]
    # index of each block's placeholder inside `plain`. Slicing `plain` with the
    # raw file line number is wrong: one block is one entry there, so the slice
    # lands somewhere else entirely and a heading from elsewhere looks like a
    # heading between two boxes. That bug read as a missing output for a file
    # whose output was one box away, and no file ever passed this branch.
    pos = [i for i, ln in enumerate(plain)
           if ln.startswith("[box ") and ln.endswith("]")]
    # if a box's own content ever contains a line that looks like a placeholder,
    # pos would be longer than blocks and every index after it would be off by
    # one. Refuse to guess instead.
    assert len(pos) == len(blocks), "placeholder count %d != block count %d" % (
        len(pos), len(blocks))

    title = re.search(r"^# (.+)$", text, re.M)
    if title:
        notes.append("h1 ok: %s" % title.group(1).strip())
    else:
        failures.append("h1: expected a '# Title' line, found none")

    for heading in ("What to do", "What you have"):
        if re.search(r"^##\s+%s\s*$" % re.escape(heading), text, re.M):
            notes.append("section '%s' ok" % heading)
        else:
            have = [h.strip() for h in re.findall(r"^##\s+(.+)$", text, re.M)]
            failures.append(
                "section '%s': expected '## %s', headings found: %s"
                % (heading, heading, have or "none")
            )

    missing = [m for m in LEGEND_MARKERS if m not in squash(text)]
    if missing:
        failures.append("legend: missing marker(s): %s" % "; ".join(missing))
    else:
        notes.append("legend ok: 3/3 markers")

    for idx, (tag, body, start) in enumerate(blocks):
        if kinds[idx] != "unprefixed":
            continue
        cmd = next((ln.strip() for ln in body if ln.strip()), "")
        failures.append(
            "box at line %d starts a command without '$': %s" % (start, cmd)
        )

    for idx, (tag, body, start) in enumerate(blocks):
        if kinds[idx] == "empty":
            failures.append(
                "box at line %d is empty: a blank fence renders as a blank "
                "block" % start
            )

    combined = split = 0
    for idx, (tag, body, start) in enumerate(blocks):
        if kinds[idx] != "command":
            continue
        cmd = next((ln.strip() for ln in body if ln.strip()), "")
        if has_output_after_command(body):
            combined += 1
            continue
        followed = False
        for j in range(idx + 1, len(blocks)):
            between = "\n".join(plain[pos[idx] + 1:pos[j]])
            if re.search(r"^##\s+\S", between, re.M):
                break
            if kinds[j] == "output":
                followed = True
                break
            if kinds[j] in ("command", "unprefixed"):
                break
        if followed:
            split += 1
            continue
        failures.append("command box at line %d has no output: %s" % (start, cmd))

    opener = opener_stats(text)
    if opener is None:
        opener_line = "opener: no '## What to do' section"
    else:
        opener_line = "opener: %d bullet(s), %d words" % opener

    summary = (
        "boxes: %d command (%d command+output in one box, %d split) / "
        "%d unprefixed / %d output / %d source / %d empty"
        % (
            kinds.count("command"),
            combined,
            split,
            kinds.count("unprefixed"),
            kinds.count("output"),
            kinds.count("source"),
            kinds.count("empty"),
        )
    )
    return failures, notes, summary, opener_line, opener


FIXTURE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "controls", "fixtures", "check_shape")

# Declared verdicts for `--selftest`, with the text each verdict must carry.
# A fixture that goes missing is a failure rather than a skip, and a RED
# fixture that prints GREEN means the detector went blind, not that the file
# got better.
SELFTEST = [
    ("opener_bullets.md", "GREEN", "3 bullet(s)"),
    ("opener_wall.md", "GREEN", "0 bullet(s)"),
    ("split_ok.md", "GREEN", "1 split"),
    ("split_bad.md", "RED", "has no output: $ echo hi"),
    ("empty_whatyouhave.md", "RED", "is empty"),
    # An output-only box whose first line starts with the letters of a command
    # must stay GREEN: the bare-command detector requires a word boundary, so
    # "shortest: ..." is not read as `sh`. Trips the false positive fixed
    # 2026-12-14.
    ("tolerant_prefix.md", "GREEN", "0 unprefixed"),
]


def selftest(root=None):
    """Run the fixtures and compare each verdict with its declared one.

    The empty-box rule shipped on 2026-11-28 closes a hole nobody could see:
    a file whose `## What you have` was one empty fence came out GREEN, and
    the old checker's own count line did not count empty boxes at all. A rule
    no file trips cannot be told from a rule that is broken, so a file built
    to trip it and a file built to pass sit beside it and both print here.
    """
    root = root or FIXTURE_DIR
    declared = len(SELFTEST)
    present = [n for n, _, _ in SELFTEST
               if os.path.isfile(os.path.join(root, n))]
    print("selftest: %d fixture(s) declared, %d present in %s"
          % (declared, len(present), root))
    bad = 0
    for name, want, hint in SELFTEST:
        path = os.path.join(root, name)
        if not os.path.isfile(path):
            print("FAIL %s: declared, not present" % name)
            bad += 1
            continue
        failures, _notes, summary, opener_line, _opener = check_file(path)
        got = "RED" if failures else "GREEN"
        # A RED names its first reason; a GREEN has no failure to quote, so the
        # hint is looked for in the count line and the opener line, which is
        # where a passing fixture's shape actually prints.
        carried = failures[0] if failures else "%s | %s" % (summary, opener_line)
        ok = got == want and hint in carried
        print("%s %-24s want %s, got %s%s"
              % ("ok  " if ok else "FAIL", name, want, got,
                 "" if ok else ": want %r in %r" % (hint, carried)))
        if not ok:
            bad += 1
    print("selftest: %d of %d as declared" % (declared - bad, declared))
    return 1 if bad else 0


def report(paths, unit="file(s)", expected=None):
    """Print one block per file and a summary. Return an exit code."""
    bad = 0
    walls = []
    with_section = 0
    for path in paths:
        print("== %s" % path)
        try:
            failures, notes, summary, opener_line, opener = check_file(path)
        except OSError as exc:
            print("FAIL could not read: %s" % exc)
            bad += 1
            continue
        for n in notes:
            print("ok   %s" % n)
        print("     %s" % summary)
        print("     %s" % opener_line)
        if opener is not None:
            with_section += 1
            if opener[0] == 0:
                walls.append((opener[1], path))
        for f in failures:
            print("FAIL %s" % f)
        if failures:
            bad += 1
            print("RED  %d problem(s)" % len(failures))
        else:
            print("GREEN")

    print()
    print("openers: %d of %d %s have zero bullets in '## What to do' "
          "(%d of the %d %s have no such section)"
          % (len(walls), with_section, unit,
             len(paths) - with_section, len(paths), unit))
    for words, path in sorted(walls, reverse=True)[:5]:
        print("  wall: %4d words, 0 bullets  %s" % (words, path))
    if expected is not None and len(paths) != expected:
        print("FAIL declared case count: expected %d case file(s), found %d"
              % (expected, len(paths)))
        bad += 1
    print("%d %s, %d red" % (len(paths), unit, bad))
    return 1 if bad else 0


def case_set(directory):
    """Run the shape gate on the CASE files in `directory`, naming and skipping
    the declared non-case (support) files so the skip is never silent."""
    import glob
    files = sorted(glob.glob(os.path.join(directory, "*.md")))
    names = [os.path.basename(f) for f in files]
    excluded = [n for n in names if n in SUPPORT]
    cases = [f for f, n in zip(files, names) if n not in SUPPORT]
    print("excluded %d non-case file(s) (declared support set):" % len(excluded))
    for n in excluded:
        print("  - %s" % n)
    print()
    return report(cases, "case file(s)", expected=EXPECTED_CASES)


def main(argv):
    if len(argv) > 1 and argv[1] == "--selftest":
        return selftest()
    if len(argv) > 2 and argv[1] == "--case-set":
        return case_set(argv[2])
    if len(argv) < 2:
        print("usage: python3 check_shape.py file.md [file.md ...]\n"
              "       python3 check_shape.py --case-set casefiles\n"
              "       python3 check_shape.py --selftest")
        return 2
    return report(argv[1:])


if __name__ == "__main__":
    sys.exit(main(sys.argv))