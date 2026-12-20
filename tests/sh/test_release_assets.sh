#!/bin/bash
# scripts/build-release.sh's split_release_asset / asset_size_gate: an asset over --max-asset-mib ships as .part-* +
# .sha256 that reassemble byte for byte, one at or under it is left alone, and the size gate names any file at or over
# the ceiling. Small files (MiB scale).
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
# the two functions, from build-release.sh itself (it sources only its pins files)
eval "$(sed -n '/^split_release_asset() {$/,/^}$/p;/^asset_size_gate() {$/,/^}$/p' "$REPO/scripts/build-release.sh")"
declare -F split_release_asset >/dev/null && declare -F asset_size_gate >/dev/null && t_ok "split_release_asset and asset_size_gate read from build-release.sh" ||
  { t_fail "build-release.sh lacks split_release_asset / asset_size_gate"; t_done; exit; }
command -v split >/dev/null && split --version 2>/dev/null | grep -q GNU || { echo "test_release_assets.sh: GNU split missing, skipped"; t_done; exit; }
N=home-sandbox-baremetal-v1.0.0-amd64.iso

echo "-- an asset over the limit is split"
D=$T_TMP/out; mkdir -p "$D"
head -c $((2 * 1048576 + 12345)) /dev/urandom >"$D/$N"
printf 'other\n' >"$D/install.sh"
want=$(sha256sum "$D/$N" | cut -d' ' -f1)
split_release_asset "$D" "$N" 1 2>"$T_TMP/err"; assert_rc $? 0 "split 2 MiB + 12345 B at 1 MiB"
assert_contains "$(cat "$T_TMP/err")" "split into 3 parts of <= 1 MiB" "says what it did"
[ ! -e "$D/$N" ] && t_ok "the unsplit ISO is gone" || t_fail "the unsplit ISO is still there"
assert_eq "$(cd "$D" && printf '%s ' "$N".part-*)" "$N.part-aa $N.part-ab $N.part-ac " "parts aa, ab, ac"
assert_eq "$(stat -c %s "$D/$N.part-aa") $(stat -c %s "$D/$N.part-ab") $(stat -c %s "$D/$N.part-ac")" "1048576 1048576 12345" "1 MiB parts, the rest in the last"
assert_eq "$(mode_of "$D/$N.part-aa")$(mode_of "$D/$N.part-ac")$(mode_of "$D/$N.sha256")" "644644644" "parts and .sha256 are 0644"
assert_eq "$(cat "$D/$N.sha256")" "$want  $N" ".sha256: the whole ISO's digest and name"
assert_eq "$(cat "$D/$N".part-* | sha256sum | cut -d' ' -f1)" "$want" "cat .part-* reassembles the ISO byte for byte"
# the documented flow: SHA256SUMS over the directory, verify, reassemble, check the .sha256
(cd "$D" && sha256sum ./* | sed 's#  \./#  #' >"$T_TMP/sums" && mv "$T_TMP/sums" SHA256SUMS)
assert_eq "$(grep -c "  $N.part-a[a-c]\$" "$D/SHA256SUMS") $(grep -c "  $N.sha256\$" "$D/SHA256SUMS")" "3 1" "SHA256SUMS lists every part and the .sha256"
R=$T_TMP/user; mkdir -p "$R"; cp "$D"/* "$R/"
(cd "$R" && sha256sum -c --ignore-missing --quiet SHA256SUMS && cat "$N".part-* >"$N" && sha256sum -c --quiet "$N.sha256"); assert_rc $? 0 "verify + reassemble + check (the docs' three lines)"
printf 'x' | dd of="$R/$N.part-ab" bs=1 seek=7 conv=notrunc 2>/dev/null
(cd "$R" && sha256sum -c --ignore-missing --quiet SHA256SUMS) 2>/dev/null; assert_rc $? 1 "a tampered part fails SHA256SUMS"
(cd "$R" && cat "$N".part-* >"$N" && sha256sum -c --quiet "$N.sha256") 2>/dev/null; assert_rc $? 1 "... and the reassembled ISO fails its .sha256"
asset_size_gate "$D" $((1048576 + 1)) 2>/dev/null; assert_rc $? 0 "size gate: every file < 1 MiB + 1"
split_release_asset "$D" "$N" 1 2>/dev/null; assert_rc $? 1 "no ISO left to split: refused"

echo "-- at or under the limit: untouched"
D2=$T_TMP/out2; mkdir -p "$D2"
head -c 1048576 /dev/urandom >"$D2/$N"; s2=$(sha256sum "$D2/$N")
split_release_asset "$D2" "$N" 1 2>/dev/null; assert_rc $? 0 "exactly 1 MiB at 1 MiB"
assert_eq "$(sha256sum "$D2/$N")" "$s2" "the ISO is kept as it is"
assert_eq "$(find "$D2" -name "$N.*" | wc -l | tr -d ' ')" 0 "no parts, no .sha256"
split_release_asset "$D2" "$N" 0 2>/dev/null; assert_rc $? 1 "MIB 0 refused (the caller skips the split)"

echo "-- leftovers refused"
D3=$T_TMP/out3; mkdir -p "$D3"
head -c $((3 * 1048576)) /dev/urandom >"$D3/$N"; : >"$D3/$N.part-zz"
split_release_asset "$D3" "$N" 1 2>"$T_TMP/err3"; assert_rc $? 1 "an existing .part-* refused"
[ -f "$D3/$N" ] && [ ! -e "$D3/$N.sha256" ] && t_ok "... with the ISO kept" || t_fail "the ISO was touched"

echo "-- the size gate"
D4=$T_TMP/out4; mkdir -p "$D4"
head -c 1000 /dev/zero >"$D4/a"; head -c 999 /dev/zero >"$D4/b"
asset_size_gate "$D4" 1000 2>"$T_TMP/err4"; assert_rc $? 1 "a file of exactly the ceiling fails"
assert_contains "$(cat "$T_TMP/err4")" "a (1000 bytes)" "names it"
assert_not_contains "$(cat "$T_TMP/err4")" "b (999" "not the one under it"
asset_size_gate "$D4" 1001 2>/dev/null; assert_rc $? 0 "all under 1001"

echo "-- build-release.sh wires it in"
B=$REPO/scripts/build-release.sh
grep -qF 'split_release_asset "$OUT" "$ISO_NAME" "$MAX_ASSET_MIB"' "$B" &&
  grep -qF 'asset_size_gate "$OUT" "$ASSET_CEILING"' "$B" && grep -q '^ASSET_CEILING=2000000000$' "$B" &&
  grep -q 'ALLOW_UNSTAMPED=0 MAX_ASSET_MIB=1800$' "$B" && t_ok "split after step 8, gate in step 9, default 1800 MiB, ceiling 2,000,000,000" || t_fail "build-release.sh wiring"
for bad in -1 abc 1907.5 99999 1908; do
  out=$(bash "$B" --version v0.0.0-ci --out "$T_TMP/rel-$bad" --bins-only --max-asset-mib "$bad" 2>&1); assert_rc $? 1 "--max-asset-mib $bad refused"
done
assert_contains "$out" "at most 1907" "says the largest"
out=$(HSBX_PRUNE_BUILD_CACHE=yes bash "$B" --version v0.0.0-ci --out "$T_TMP/rel-p" --bins-only 2>&1); assert_rc $? 1 "HSBX_PRUNE_BUILD_CACHE other than 0/1 refused"
t_done
