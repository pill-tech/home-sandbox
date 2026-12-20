#!/bin/bash
# Tiny assertion helpers for the shell tests (sourced).
# shellcheck disable=SC2034  # used by the test scripts that source this file
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
T_FAILS=0
T_COUNT=0
T_TMP=$(mktemp -d)
trap 'rm -rf "$T_TMP"' EXIT

t_ok() { T_COUNT=$((T_COUNT + 1)); printf '  ok   %s\n' "$*"; }
t_fail() { T_COUNT=$((T_COUNT + 1)); T_FAILS=$((T_FAILS + 1)); printf '  FAIL %s\n' "$*"; }
assert_eq() { if [ "$1" = "$2" ]; then t_ok "$3"; else t_fail "$3 (got '$1', want '$2')"; fi; }
assert_contains() { if grep -qF -- "$2" <<<"$1"; then t_ok "$3"; else t_fail "$3 (missing: $2)"; fi; }
assert_not_contains() { if grep -qF -- "$2" <<<"$1"; then t_fail "$3 (found: $2)"; else t_ok "$3"; fi; }
assert_match() { if grep -qE -- "$2" <<<"$1"; then t_ok "$3"; else t_fail "$3 (no match: $2)"; fi; }
assert_no_match() { if grep -qE -- "$2" <<<"$1"; then t_fail "$3 (matched: $(grep -E -- "$2" <<<"$1" | head -1))"; else t_ok "$3"; fi; }
assert_rc() { if [ "$1" = "$2" ]; then t_ok "$3"; else t_fail "$3 (exit $1, want $2)"; fi; }
mode_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
t_done() {
  printf '%s: %d checks, %d failed\n' "$(basename "$0")" "$T_COUNT" "$T_FAILS"
  [ "$T_FAILS" = 0 ]
}
