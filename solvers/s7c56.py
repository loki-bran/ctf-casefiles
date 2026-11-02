#!/usr/bin/env python3
"""Cryptopals Set 7 / Challenge 56 -- RC4 single-byte biases.

    python3 solvers/s7c56.py              # check the recorded runs (fast)
    python3 solvers/s7c56.py --search     # recompile and rerun the attack (~7 min)

The bet this file settles:

  Given an oracle that returns RC4(request || cookie, fresh random key), can you
  read the cookie without ever learning a key?

Yes, because RC4's keystream is not uniform: at some positions one byte value is
more likely than the other 255. The request is mine to choose, so I slide the
cookie until a byte lands on a biased position, ask a few million times, and
take the most frequent ciphertext value. It is the plaintext byte XOR the
biased keystream value.

What is printed, in this order:
  1. the measured bias, from data/s7c56_bias.txt, in sigma over uniform,
  2. the same measurement from a second seed, so the byte is not a fluke,
  3. the recovery run at 2^25 encryptions per batch: every byte, its margin,
  4. the run at 2^23 per batch, which loses exactly one byte, at 0.55 sigma --
     the run that fails also says which byte it is unsure about,
  5. the guess I started with, tested: the folklore byte 0x00, flat,
  6. with --search: the C attack recompiled and rerun from the committed seed,
     which reproduces the recovered cookie byte for byte.

Why --search is separate: the attack needs gcc and it costs about 7 minutes of
one core. The recorded runs need neither, so this file stays runnable on a
machine without a compiler. If you want to watch it happen rather than check it,
run --search.
"""

import base64
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DATA = os.path.join(ROOT, "data")

COOKIE_B64 = "QkUgU1VSRSBUTyBEUklOSyBZT1VSIE9WQUxUSU5F"
COOKIE = base64.b64decode(COOKIE_B64)

LINE = re.compile(
    r"L=\s*(\d+) cookie\[\s*(\d+)\] at z(\d+) bias=0x([0-9a-f]{2}) -> "
    r"ct_mode=0x([0-9a-f]{2}) count=(\d+) runner_up=0x([0-9a-f]{2}) count=(\d+) "
    r"margin=([+-][0-9.]+) sigma")
TOP = re.compile(r"index\s+(\d+) \(z\d+\):\s+top1=0x([0-9a-f]{2}) "
                 r"count=\d+ p=([0-9.]+) \(1/256=[0-9.]+, ([+-][0-9.]+) sigma\)")

_fails = []


def check(label, ok):
    print(f"  {'ok  ' if ok else 'FAIL'} {label}: {ok}")
    if not ok:
        _fails.append(label)


def read(name):
    with open(os.path.join(DATA, name), encoding="utf-8") as fh:
        return fh.read()


def parse_recovery(text):
    """[(j, z, bias, mode, count, runner, margin)] in file order."""
    out = []
    for line in text.splitlines():
        m = LINE.search(line)
        if m:
            out.append((int(m.group(2)), int(m.group(3)), int(m.group(4), 16),
                        int(m.group(5), 16), int(m.group(6)),
                        int(m.group(7), 16), float(m.group(9))))
    return out


def parse_tops(text):
    return {int(m.group(1)): (int(m.group(2), 16), float(m.group(3)), float(m.group(4)))
            for m in (TOP.search(l) for l in text.splitlines()) if m}


def main():
    # ---- 1. the measured bias -------------------------------------------
    bias_text = read("s7c56_bias.txt")
    rows = parse_tops(bias_text)
    samples = re.search(r"samples=(\d+)", bias_text).group(1)
    print(f"  bias measurement: {samples} random 128-bit keys, uniform expectation 65536 per value")
    for idx in (15, 31):
        v, p, dev = rows[idx]
        print(f"  z{idx + 1} top byte 0x{v:02x}: p={p:.6f} = {p * 256:.3f}/256 ({dev:+.2f} sigma over uniform)")
    check("both spikes are above 5 sigma", rows[15][2] > 5 and rows[31][2] > 5)
    rows2 = parse_tops(read("s7c56_bias2.txt"))
    print(f"  second seed, same two positions: z16 0x{rows2[15][0]:02x} ({rows2[15][2]:+.2f} sigma), "
          f"z32 0x{rows2[31][0]:02x} ({rows2[31][2]:+.2f} sigma)")
    check("a second seed picks the same bias byte",
          rows2[15][0] == rows[15][0] and rows2[31][0] == rows[31][0])

    # ---- 2. the recovery -------------------------------------------------
    rec = parse_recovery(read("s7c56_recovery.txt"))
    recovered = {r[0]: r[3] ^ r[2] for r in rec}
    n_batch, n_total = 16, 33554432
    print(f"  recovery: {n_batch} request lengths, {n_total} encryptions each, "
          f"{n_batch * n_total} total")
    print(f"  bytes recovered: {len(recovered)} of {len(COOKIE)}")
    check("every cookie position arrives exactly once",
          sorted(recovered) == list(range(len(COOKIE))))
    got = bytes(recovered.get(j, 0) for j in range(len(COOKIE)))
    check("every recovered byte is printable ASCII", all(32 <= b < 127 for b in got))
    print(f"  recovered: {got.decode('ascii', 'replace')}")
    check("it equals the cookie the oracle was given", got == COOKIE)
    worst = min(rec, key=lambda r: r[6])
    print(f"  weakest byte: cookie[{worst[0]}] at z{worst[1]}, margin {worst[6]:+.2f} sigma")
    check("every byte cleared 3 sigma", all(r[6] > 3 for r in rec))

    # ---- 3. the run below the threshold, which fails but flags itself -----
    low = parse_recovery(read("s7c56_below_threshold.txt"))
    low_got = {r[0]: r[3] ^ r[2] for r in low}
    wrong = [j for j in range(len(COOKIE)) if low_got.get(j) != COOKIE[j]]
    low_worst = min(low, key=lambda r: r[6])
    print(f"  same attack at 2^23 per batch: {len(wrong)} byte(s) wrong, "
          f"read as {bytes(low_got.get(j, 0) for j in range(len(COOKIE))).decode('ascii', 'replace')}")
    check("it loses exactly one byte", len(wrong) == 1)
    check("that byte's margin is under 1 sigma, so the run flags itself",
          bool(wrong) and low_worst[0] == wrong[0] and low_worst[6] < 1.0)
    print(f"  the byte it lost: cookie[{wrong[0]}] at z{low_worst[1]}, margin {low_worst[6]:+.2f} sigma")

    # ---- 4. the guess I started with, tested -----------------------------
    guessed = [j for j in range(len(COOKIE))
               if rec[[r[0] for r in rec].index(j)][3] == COOKIE[j]]
    p00 = float(re.search(r"top3=0x00 count=\d+ p=([0-9.]+) \(", bias_text.splitlines()[1]).group(1))
    print(f"  wrong move: assume the biased keystream byte is 0x00 "
          f"(measured p(0x00)={p00:.6f} at z16, +2.34 sigma, third place) "
          f"instead of 0x{rows[15][0]:02x}")
    check("that assumption recovers 0 of 30 bytes", not guessed)

    # ---- 5. optional: rebuild and rerun ----------------------------------
    if "--search" in sys.argv:
        exe = "/tmp/s7c56_search"
        subprocess.run(["gcc", "-O2", "-o", exe, os.path.join(HERE, "s7c56.c"), "-lm"], check=True)
        out = subprocess.run([exe, "33554432", "20261102"], capture_output=True, text=True).stdout
        line = [l for l in out.splitlines() if l.startswith("recovered bytes as base64")][0]
        print(f"  --search rebuilt and reran it: {line}")
        check("the rebuilt run reproduces the committed cookie",
              line.endswith(COOKIE.decode()))

    total = 9 + (1 if "--search" in sys.argv else 0)
    print(f"{total - len(_fails)} passed, {len(_fails)} failed")
    return 1 if _fails else 0


if __name__ == "__main__":
    sys.exit(main())
