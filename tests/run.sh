#!/bin/bash
# tests/run.sh: every unit / dry-run test (shell + Python). Exit 0 only when all pass.
# Nothing here needs root, a disk, a network or a live host: the installers run under --root / --dry-run, the egress
# and DNS helpers in dry-run, the renderers on fixtures. Tests that need a real tool (unbound, nft with privileges,
# GNU coreutils) skip themselves when it is missing.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
rc=0
n=0
for t in tests/sh/test_*.sh; do
  [ -f "$t" ] || continue
  n=$((n + 1))
  echo "== $t"
  bash "$t" || rc=1
done
[ "$n" -gt 0 ] || { echo "no shell tests found"; rc=1; }
echo "== python"
python3 -m unittest discover -s tests/py -v || rc=1
echo
if [ "$rc" = 0 ]; then echo "tests: PASS"; else echo "tests: FAIL"; fi
exit "$rc"
