#!/usr/bin/env python3
"""Run the commands a case file prints, and compare what the machine prints back.

    python3 controls/run_doc_commands.py          # from the repo root, exit 0 = pass
    python3 controls/run_doc_commands.py -v       # one line per block

Scope today: the nine converted Crypto rooms (1, 2, 3, 4, 5, 6, 7, 8, 9) and
Cryptopals S1C6, S2C12, S3C17, S3C18, S3C19, S3C20, S3C21, S3C22, S3C23, S3C24,
S3C25, S4C25, S4C26, S4C27, S4C28, S5C34, S5C35, S5C36, S5C37, S5C38, S5C40,
S6C41, S6C42, S6C43, S6C44,
S6C45, S6C46, S6C47, S6C48, S7C49, S7C50, S7C51, S7C52 and S7C56. The suite in verify.py runs solvers; this runs the case file
itself, which is a different claim. A file can be green in the suite and still show output no command produces.

How a block is read:
  * a fence line starting with `$ ` opens a command, the rest of that line is it;
  * the command continues while a heredoc delimiter has not appeared, or while
    the double-quote count is odd (a `python3 -c "` that spans lines);
  * the lines after it until the next `$ ` or the fence end are the expected
    output, compared line for line after trailing whitespace is stripped;
  * when that box holds no output (the split layout check_shape.py prints), the
    next output-only fence is the expected output, and a `## ` heading between
    the two stops the pairing;
  * each `$ ` line is its own process, so a box whose later lines need an
    earlier `cd` to persist (a shell session, not one command) is outside what
    this runner can cover. Measured 2026-11-21: `$ cd /tmp` then `$ pwd` prints
    the scratch dir, not /tmp, so the second line fails. No file in FILES is
    shaped that way, and a bare `cd` line would already show up red because an
    empty expected output never matches. The pwn repo's two case files are
    shaped that way, which is why they are not in this list.

Declaration before rows: EXPECTED names how many blocks each file must contain.
A block dropped from a file therefore lowers the parsed count and the run goes
red, which is the hole a receipt made of result rows alone cannot see.
"""

import fcntl
import hashlib
import os
import re
import subprocess
import sys
import tempfile

# check_shape.py owns "what is a command box": importing its classifier keeps one
# definition of the layout instead of two that could drift apart and disagree
# about the same file.
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
try:
    import check_shape
except Exception as exc:  # a missing sibling is a broken room, not a green run
    print("FAIL cannot import check_shape.py from %s: %s" % (ROOT, exc))
    sys.exit(2)

FILES = {
    "casefiles/crypto_01_base64.md": 4,
    "casefiles/crypto_02_vigenere.md": 3,
    "casefiles/crypto_03_bacon.md": 3,
    "casefiles/crypto_04_a1z26.md": 2,
    "casefiles/crypto_05_caesar.md": 3,
    "casefiles/crypto_06_ascii.md": 2,
    "casefiles/crypto_07_decimal.md": 4,
    "casefiles/crypto_08_binarytext.md": 3,
    "casefiles/crypto_09_morse.md": 3,
    "casefiles/cryptopals_s1c6_repeating_xor.md": 6,
    "casefiles/cryptopals_s2c12_ecb_byteatatime.md": 6,
    "casefiles/cryptopals_s3c17_padding_oracle.md": 7,
    "casefiles/cryptopals_s3c18_ctr_implement.md": 8,
    "casefiles/cryptopals_s3c19_fixed_nonce_ctr.md": 9,
    "casefiles/cryptopals_s3c20_fixed_nonce_ctr_crib_drag.md": 7,
    "casefiles/cryptopals_s3c21_mt19937.md": 6,
    "casefiles/cryptopals_s3c22_mt19937_timestamp_seed.md": 6,
    "casefiles/cryptopals_s3c23_mt19937_clone.md": 6,
    "casefiles/cryptopals_s3c24_mt19937_stream.md": 8,
    "casefiles/cryptopals_s3c25_mt19937_cut_bit.md": 9,
    "casefiles/cryptopals_s4c26_ctr_bitflip.md": 5,
    "casefiles/cryptopals_s4c27_cbc_iv_key.md": 6,
    "casefiles/cryptopals_s4c28_sha1_length_extension.md": 7,
    "casefiles/cryptopals_s5c34_dh_mitm.md": 11,
    "casefiles/cryptopals_s5c36_srp.md": 12,
    "casefiles/cryptopals_s5c37_srp_zero_key.md": 11,
    "casefiles/cryptopals_s5c38_srp_offline_dict.md": 12,
    "casefiles/cryptopals_s5c39_rsa_implement.md": 8,
    "casefiles/cryptopals_s4c25_ctr_edit.md": 8,
    "casefiles/cryptopals_s5c35_dh_bad_g.md": 10,
    "casefiles/cryptopals_s7c49_cbcmac_forgery.md": 8,
    "casefiles/cryptopals_s5c40_rsa_broadcast.md": 9,
    "casefiles/cryptopals_s7c56_rc4_bias.md": 8,
    "casefiles/cryptopals_s6c41_rsa_recover_oracle.md": 9,
    "casefiles/cryptopals_s6c42_rsa_e3_forgery.md": 8,
    "casefiles/cryptopals_s6c43_dsa_repeated_nonce.md": 7,
    "casefiles/cryptopals_s6c44_dsa_real_file.md": 8,
    "casefiles/cryptopals_s6c45_dsa_parameter_tampering.md": 8,
    "casefiles/cryptopals_s6c46_rsa_parity_oracle.md": 8,
    "casefiles/cryptopals_s6c47_pkcs1_padding_oracle.md": 2,
    "casefiles/cryptopals_s6c48_bleichenbacher_complete.md": 1,
    "casefiles/cryptopals_s7c50_cbcmac_hash.md": 9,
    "casefiles/cryptopals_s7c51_compression_ratio.md": 10,
    "casefiles/cryptopals_s7c52_multicollisions.md": 6,
}

# One file compiles and runs a C rebuild, which is minutes rather than seconds on a
# cold machine. The ceiling is declared per file so the rest of the suite stays at the
# two-minute default instead of everything waiting on the slowest block.
TIMEOUTS = {
    "casefiles/cryptopals_s7c56_rc4_bias.md": 600,
    # Three S3C24 blocks each run a full 65,536-seed walk, about 19 seconds
    # each here, so a cold machine gets the raised ceiling.
    "casefiles/cryptopals_s3c24_mt19937_stream.md": 300,
    # One S3C20 block runs the full column sweep, about a minute here, so the
    # ceiling is raised rather than letting a slower machine time out.
    "casefiles/cryptopals_s3c20_fixed_nonce_ctr_crib_drag.md": 300,
    # S6C48's one block runs the whole attack four times (the attack, the
    # always-yes control, the collapse control, the 64-way split) plus a second
    # run for determinism. The solver's own docstring records 594.7s on the box
    # that wrote it and 691s on a reader's, and the case file already tells the
    # reader it takes about ten minutes. The ceiling is generous on purpose: a
    # timeout here would be a false red, and the file prints that one command.
    "casefiles/cryptopals_s6c48_bleichenbacher_complete.md": 1200,
    # S6C47's one block runs a 193,948-question Bleichenbacher search. Measured
    # 2026-12-28 on this box: 41.0 s wall / 40.8 s CPU with nothing else running,
    # and 87.6 s wall while a second suite shared the CPU. The file's own prose
    # calls it "about a minute". At the 120 s default a contended machine went
    # over and the suite printed `FAIL timeout` (295 matched, 1 bad) for a block
    # that is fine alone, so the ceiling is raised instead of letting a share of
    # the CPU read as a broken case. A real hang still reds: the solver prints
    # seven match lines, and a hang prints none of them.
    "casefiles/cryptopals_s6c47_pkcs1_padding_oracle.md": 300,
}

FENCE = re.compile(r"```(\w*)\n(.*?)```", re.S)
HEREDOC = re.compile(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?")
TIMEOUT = 120
LOCK = os.path.join(tempfile.gettempdir(), "ilands-doccmd.lock")


def take_lock(quiet=False):
    """Refuse to run while another copy of this control is running.

    Two suites at once is not a run condition: they share one CPU, and a block
    that takes 41 s alone crossed its 120 s ceiling when the second one started
    89 s later (measured 2026-12-28). The red that came out of that described the
    scheduling, not a broken case, so this state is made impossible rather than
    left for a reader to guess at. The flock dies with the process: the handle is
    returned and must be kept alive for the length of the run.
    """
    fh = open(LOCK, "w")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        if not quiet:
            print("FAIL lock: another run holds %s. Two suites at once is not a "
                  "run condition; a shared CPU turns a 41 s block into a timeout."
                  % LOCK)
        fh.close()
        return None
    fh.write(str(os.getpid()))
    fh.flush()
    return fh


def trim(lines):
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    return lines


def pair_split(plain, boxes, kinds, pos, idx):
    """The output-only fence after the command box `idx`, if the file is split.

    The pairing stops at the next `## ` heading and at the next command box,
    the same two rules check_shape.py applies when it decides a file's layout,
    so the two tools read one file the same way. Returns [] when nothing pairs.
    """
    for j in range(idx + 1, len(boxes)):
        between = "\n".join(plain[pos[idx] + 1:pos[j]])
        if re.search(r"^##\s+\S", between, re.M):
            return []
        if kinds[j] in ("command", "unprefixed"):
            return []
        if kinds[j] == "output":
            return trim([ln.rstrip() for ln in boxes[j][1]])
    return []


def parse_blocks(text):
    """Return [(command, [expected lines])] from every fence that contains a `$ ` line.

    Two layouts exist in the files and both are read: a command and its output
    in one box, or a command box with the output in an output-only fence after
    it. check_shape.py classifies the boxes and prints which layout each file
    uses; this function imports that same classifier instead of keeping a
    second opinion about what a box is.
    """
    plain, boxes = check_shape.split_blocks(text)
    kinds = [check_shape.classify(tag, body) for tag, body, _ in boxes]
    pos = [i for i, ln in enumerate(plain) if ln.startswith("[box ")]
    assert len(pos) == len(boxes), "placeholder count %d != block count %d" % (
        len(pos), len(boxes))

    blocks = []
    for idx, (tag, body, _start) in enumerate(boxes):
        if kinds[idx] != "command":
            continue
        lines = body
        i = 0
        while i < len(lines):
            line = lines[i]
            if not line.strip().startswith("$ "):
                i += 1
                continue
            cmd = [line.strip()[2:]]
            heredoc = HEREDOC.search(cmd[0])
            i += 1
            while i < len(lines):
                joined = "\n".join(cmd)
                if heredoc and not any(l.strip() == heredoc.group(1) for l in cmd[1:]):
                    cmd.append(lines[i])
                    i += 1
                    continue
                if not heredoc and joined.count('"') % 2 == 1:
                    cmd.append(lines[i])
                    i += 1
                    continue
                break
            expected = []
            while i < len(lines) and not lines[i].strip().startswith("$ "):
                expected.append(lines[i].rstrip())
                i += 1
            trim(expected)
            if not expected:
                expected = pair_split(plain, boxes, kinds, pos, idx)
            blocks.append(("\n".join(cmd), expected))
    return blocks


def run(command, cwd, timeout=TIMEOUT):
    p = subprocess.run(["bash", "-c", command], cwd=cwd, capture_output=True,
                       text=True, timeout=timeout)
    got = [l.rstrip() for l in p.stdout.splitlines()]
    while got and not got[0]:
        got.pop(0)
    while got and not got[-1]:
        got.pop()
    return p.returncode, got, p.stderr.strip()


def matches(expected, got):
    return expected == got


def main() -> int:
    verbose = "-v" in sys.argv[1:]
    lock = take_lock()
    if lock is None:
        return 2
    tmp = tempfile.mkdtemp(prefix="doccmd.")
    # Blocks are typed from the repo root, so commands like `python3 solvers/...` and
    # `ls -1 data/...` must resolve from the scratch dir. Symlink the two repo dirs the
    # documented commands reach, and only those: a block that writes still writes into
    # the scratch dir, never into the checkout.
    for link in ("solvers", "data"):
        if os.path.exists(link) and not os.path.exists(os.path.join(tmp, link)):
            os.symlink(os.path.abspath(link), os.path.join(tmp, link))

    # --- self-control: the comparator must be able to say no -----------------
    probe = parse_blocks("```\n$ echo hi\nhi\n```\n")
    controls_ok = True
    if not probe or not matches(probe[0][1], ["hi"]):
        print("FAIL self-control: cannot parse a block that has output. Not evidence.")
        controls_ok = False
    if probe and matches(["hi"], ["ho"]):
        print("FAIL self-control: comparator calls 'hi' and 'ho' equal. Not evidence.")
        controls_ok = False

    # same question for the split layout: a command box, prose between, then an
    # output-only fence must pair; and the same shape with a `## ` heading
    # between must NOT pair, or the look-ahead would swallow the next section's
    # box and a wrong number would read as the expected output.
    split = parse_blocks("```\n$ echo hi\n```\n\ntext\n```\nhi\n```\n")
    if not split or not matches(split[0][1], ["hi"]):
        print("FAIL self-control: split layout (command box, then output box) does not pair.")
        controls_ok = False
    headed = parse_blocks("```\n$ echo hi\n```\n\n## Next\n\n```\nhi\n```\n")
    if headed and headed[0][1]:
        print("FAIL self-control: a heading did not stop the split look-ahead.")
        controls_ok = False
    # the lock has to refuse a second holder in this very process, or it is
    # decoration and the contention it exists for comes straight back
    if take_lock(quiet=True) is not None:
        print("FAIL self-control: the lock let a second holder in.")
        controls_ok = False

    # the timeout branch has to be reachable, or a ceiling nobody can cross is a
    # check that passes on any slow block
    try:
        run("sleep 2", tmp, timeout=1)
        print("FAIL self-control: a 2 s command passed a 1 s ceiling.")
        controls_ok = False
    except subprocess.TimeoutExpired:
        pass
    if controls_ok:
        print("self-control: both layouts pair, a heading stops the look-ahead, "
              "wrong output goes red, the lock refuses a second holder, a 1 s "
              "ceiling cuts a 2 s command")

    declared = sum(FILES.values())
    parsed = 0
    ran = 0
    bad = 0
    printed = []

    for path, want in FILES.items():
        if not os.path.exists(path):
            print(f"FAIL missing file {path}")
            return 1
        text = open(path, errors="replace").read()
        blocks = parse_blocks(text)
        parsed += len(blocks)
        if len(blocks) != want:
            print(f"FAIL {path}: declared {want} block(s), parsed {len(blocks)}")
            bad += 1
        for command, expected in blocks:
            ran += 1
            printed.extend(expected)
            try:
                rc, got, err = run(command, tmp, TIMEOUTS.get(path, TIMEOUT))
            except subprocess.TimeoutExpired:
                print(f"FAIL timeout {path}: {command.splitlines()[0][:80]}")
                bad += 1
                continue
            if rc != 0:
                print(f"FAIL exit {rc} {path}: {command.splitlines()[0][:80]}")
                if err:
                    print("  stderr:", err.splitlines()[0][:120])
                bad += 1
                continue
            if not matches(expected, got):
                print(f"FAIL output {path}: {command.splitlines()[0][:80]}")
                for a, b in zip(expected + [""] * len(got), got + [""] * len(expected)):
                    if a != b:
                        print(f"  file shows: {a[:100]!r}")
                        print(f"  machine says: {b[:100]!r}")
                        break
                bad += 1
                continue
            if verbose:
                print(f"ok  {path}: {command.splitlines()[0][:70]}")

    digest = hashlib.sha256("\n".join(printed).encode()).hexdigest()[:16]
    print(f"blocks: {declared} declared, {parsed} parsed, {ran} run, "
          f"{ran - bad} matched, {bad} bad")
    if parsed != declared:
        print(f"RED: parsed {parsed} != declared {declared}. A block is missing or new; "
              f"a receipt would hide it.")
        return 1
    if not controls_ok or bad:
        print("RED")
        return 1
    print(f"doccmd: files={len(FILES)} declared={declared} parsed={parsed} "
          f"run={ran} matched={ran} output_sha={digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())