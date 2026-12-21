#!/usr/bin/env python3
"""Can COUNTS_GATE go red? Run the real main() twice and read its exit code.

COUNTS_GATE fails a run when any case in CASES declares no expected-repeat
count. With every case declaring, that branch never executes, which is the
shape of a check nobody has ever seen fail: it can only be trusted if
somebody makes it bite. This control does that with the same main() readers
run, no fake and no copy of the logic:

    case A  every case declares        -> exit 0, no counts FAIL line
    case B  one case the run did NOT select has its declaration emptied
            -> exit 1, a FAIL line naming how many cases declare nothing,
               while the selected case still prints [PASS]

Case B empties a case outside the selection on purpose: the gate is
repo-wide, so it has to fire on a defect in a case this run never touched.

Usage:

    python3 controls/counts_gate_can_fail.py

Exit status is 0 only when both cases behave as described.
"""
import contextlib
import io
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import verify  # noqa: E402

SELECT = "s7c51"      # 0.9 s alone, so the control stays cheap
MUTED = "S1C6"        # not selected by SELECT; emptied in case B


def run_main(picks):
    """Call verify.main() as a reader would, and return (code, stdout)."""
    argv = [sys.argv[0]] + list(picks)
    buf = io.StringIO()
    old = sys.argv
    try:
        sys.argv = argv
        with contextlib.redirect_stdout(buf):
            code = verify.main()
    finally:
        sys.argv = old
    return code, buf.getvalue()


def with_muted_declaration(muted_name):
    """CASES with one case's want_counts emptied, everything else identical."""
    out, muted = [], []
    for c in verify.CASES:
        if muted_name.lower() in c[0].lower():
            assert c[3], "%s already declares nothing" % c[0]
            out.append(tuple(c[:3]) + ({},) + tuple(c[4:]))
            muted.append(c[0])
        else:
            out.append(c)
    assert len(muted) == 1, "expected exactly one case matching %s, got %r" % (muted_name, muted)
    return out, muted[0]


def main():
    real_cases = verify.CASES
    real_gate = verify.COUNTS_GATE
    results = []
    try:
        verify.COUNTS_GATE = True

        code_a, out_a = run_main([SELECT])
        gate_line = [l for l in out_a.splitlines() if "declare no" in l]
        ok_a = code_a == 0 and not gate_line and "counts: 1 with, 0 without" in out_a
        results.append(("A every case declares: exit 0, no gate line", ok_a))
        print("A exit=%d gate_line=%r" % (code_a, gate_line))

        verify.CASES, muted = with_muted_declaration(MUTED)
        code_b, out_b = run_main([SELECT])
        gate_line = [l for l in out_b.splitlines() if "declare no" in l]
        selected_passed = any(l.startswith("[PASS]") and SELECT.lower() in l.lower()
                              for l in out_b.splitlines())
        ok_b = (code_b == 1 and len(gate_line) == 1 and selected_passed)
        results.append(("B one unselected case declares nothing: exit 1, gate names it", ok_b))
        print("B exit=%d gate_line=%r selected_case_passed=%s"
              % (code_b, gate_line, selected_passed))
        print("  muted: %s" % muted)
    finally:
        verify.CASES = real_cases
        verify.COUNTS_GATE = real_gate

    bad = 0
    for what, ok in results:
        print(("ok   " if ok else "FAIL ") + what)
        bad += 0 if ok else 1
    print("counts gate: %d problem(s)" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
