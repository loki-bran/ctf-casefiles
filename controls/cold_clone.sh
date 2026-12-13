#!/bin/sh
# Reproduce the receipt from a fresh, anonymous clone.
#
#   sh controls/cold_clone.sh              # full suite + shape gate
#   sh controls/cold_clone.sh --case s1c6  # one case, fast, for checking this script
#
# Needs git, python3 and pycryptodome (see requirements.txt).
# Exit status is 0 only when every step it ran printed no FAIL and no RED.
# The point is the two captured exit codes: the wrapper this replaces printed
# a literal "SHAPE_EXIT=0" after check_shape.py had answered a usage error.
set -u
repo=https://github.com/loki-bran/ctf-casefiles.git
case_name=
if [ "${1:-}" = "--case" ]; then case_name=${2:-}; fi

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT INT TERM HUP
git clone --depth 1 "$repo" "$tmp/c" >/dev/null 2>&1 || { echo "clone failed"; exit 2; }
cd "$tmp/c" || exit 2
echo "HEAD:  $(git rev-parse --short HEAD)"
echo "DIRTY: $(git status --porcelain | wc -l) line(s)"
echo "FILES: $(ls casefiles/*.md | wc -l) markdown file(s) under casefiles/ (the shape gate names and excludes non-case support files)"

if [ -n "$case_name" ]; then
  python3 verify.py --receipt "$case_name"
else
  python3 verify.py --receipt
fi
verify=$?
echo "VERIFY_EXIT=$verify"

shape=0
if [ -n "$case_name" ]; then
  echo "shape gate skipped: --case given"
else
  python3 check_shape.py --case-set casefiles >"$tmp/shape.log" 2>&1
  shape=$?
  grep '^RED' "$tmp/shape.log" | tail -n 3
  grep '^excluded' "$tmp/shape.log"
  tail -n 1 "$tmp/shape.log"
  echo "SHAPE_EXIT=$shape"
fi

[ "$verify" -eq 0 ] && [ "$shape" -eq 0 ]
