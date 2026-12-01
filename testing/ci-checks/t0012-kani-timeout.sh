#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
# shellcheck disable=SC2016,SC2329 # test_expect_success evaluates the body.
#
# t0012 -- the Kani runner checks timeout, memory and proof class options.

cd "$(dirname "$0")/.." || exit 1
# shellcheck source=testing/test-lib.sh
. ./test-lib.sh
root=$(cd .. && pwd)
cache=${XDG_CACHE_HOME:-$HOME/.cache}/pt
mkdir -p "$cache"
work=
cleanup() {
    [ -z "$work" ] || rm -rf "$work" || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
work=$(mktemp -d "$cache/kani-timeout.XXXXXX")
mkdir -p "$work/tree/testing/proofs/kani" "$work/tree/rust/src/util" "$work/bin"
cp "$root/testing/proofs/kani/run.sh" "$root/testing/proofs/kani/plan.awk" \
    "$root/testing/proofs/kani/version" "$work/tree/testing/proofs/kani/"
cp "$root/testing/proofs/kani/version" "$work/version"
printf '%s\n' '#[kani::proof]' 'fn one() {}' \
    >"$work/tree/rust/src/util/kani.rs"
cat >"$work/bin/cargo" <<'SH'
#!/bin/sh
set -eu
if [ "$1" = kani ] && [ "${2-}" = --version ]; then
    printf 'Kani Rust Verifier %s\n' "$(cat "$KANI_FIXTURE/version")"
    exit 0
fi
[ "$1" = kani ]
printf '%s\n' "$(ulimit -v)" >>"$KANI_FIXTURE/limits"
printf '%s\n' "$*" >>"$KANI_FIXTURE/calls"
SH
cat >"$work/bin/timeout" <<'SH'
#!/bin/sh
set -eu
[ "$1" = -k ]
printf '%s\n' "$3" >>"$KANI_FIXTURE/durations"
shift 3
exec "$@"
SH
chmod +x "$work/bin/cargo" "$work/bin/timeout"

run() {
    (cd "$work/tree" &&
        env PATH="$work/bin:$PATH" KANI_FIXTURE="$work" \
            KANI_TIMEOUT=17 KANI_MEM_KIB=65536 \
            KANI_CLASS="${KANI_CLASS:-normal}" testing/proofs/kani/run.sh) \
        >"$work/out" 2>"$work/err"
}

test_expect_success 'the global timeout applies without an override' '
    printf "one\n" >"$work/tree/testing/proofs/kani/proofs.list" &&
    : >"$work/durations" &&
    : >"$work/limits" &&
    run &&
    grep -qx 17s "$work/durations" &&
    grep -qx 65536 "$work/limits" &&
    grep -q "kani: 1 harnesses hold" "$work/out"
'

test_expect_success 'a listed timeout overrides the global timeout' '
    printf "one timeout=31\n" >"$work/tree/testing/proofs/kani/proofs.list" &&
    : >"$work/durations" &&
    run &&
    grep -qx 31s "$work/durations"
'

test_expect_success 'zero and nonnumeric timeouts are refused' '
    printf "one timeout=0\n" >"$work/tree/testing/proofs/kani/proofs.list" &&
    : >"$work/durations" &&
    ! run &&
    grep -q "invalid timeout" "$work/err" &&
    [ ! -s "$work/durations" ] &&
    printf "one timeout=abc\n" >"$work/tree/testing/proofs/kani/proofs.list" &&
    ! run &&
    grep -q "invalid timeout" "$work/err" &&
    [ ! -s "$work/durations" ]
'

test_expect_success 'duplicate timeouts and unknown options are refused' '
    printf "one timeout=31 timeout=32\n" >"$work/tree/testing/proofs/kani/proofs.list" &&
    : >"$work/durations" &&
    ! run &&
    grep -q "duplicate timeout" "$work/err" &&
    [ ! -s "$work/durations" ] &&
    printf "one other=31\n" >"$work/tree/testing/proofs/kani/proofs.list" &&
    ! run &&
    grep -q "unknown option" "$work/err" &&
    [ ! -s "$work/durations" ]
'

test_expect_success 'a listed memory limit overrides the global limit' '
    printf "one mem=131072\n" >"$work/tree/testing/proofs/kani/proofs.list" &&
    : >"$work/limits" &&
    run &&
    grep -qx 131072 "$work/limits"
'

test_expect_success 'bad and duplicate memory limits are refused' '
    printf "one mem=0\n" >"$work/tree/testing/proofs/kani/proofs.list" &&
    ! run && grep -q "invalid memory limit" "$work/err" &&
    printf "one mem=abc\n" >"$work/tree/testing/proofs/kani/proofs.list" &&
    ! run && grep -q "invalid memory limit" "$work/err" &&
    printf "one mem=131072 mem=65536\n" >"$work/tree/testing/proofs/kani/proofs.list" &&
    ! run && grep -q "duplicate memory limit" "$work/err" &&
    printf "one mem=67108864\n" >"$work/tree/testing/proofs/kani/proofs.list" &&
    ! run && grep -q "needs class=large" "$work/err"
'

test_expect_success 'large proofs run only in the large class' '
    printf "%s\n" "#[kani::proof]" "fn one() {}" \
        "#[kani::proof]" "fn two() {}" >"$work/tree/rust/src/util/kani.rs" &&
    printf "%s\n" "one" "two class=large mem=131072" \
        >"$work/tree/testing/proofs/kani/proofs.list" &&
    : >"$work/calls" &&
    KANI_CLASS=normal run &&
    [ "$(wc -l <"$work/calls")" -eq 1 ] &&
    grep -q "::one" "$work/calls" &&
    : >"$work/calls" &&
    : >"$work/limits" &&
    KANI_CLASS=large run &&
    [ "$(wc -l <"$work/calls")" -eq 1 ] &&
    grep -q "::two" "$work/calls" &&
    grep -qx 131072 "$work/limits"
'

test_expect_success 'bad and duplicate proof classes are refused' '
    printf "%s\n" "one class=other" "two class=large" \
        >"$work/tree/testing/proofs/kani/proofs.list" &&
    ! run && grep -q "invalid class" "$work/err" &&
    printf "%s\n" "one class=large class=normal" "two" \
        >"$work/tree/testing/proofs/kani/proofs.list" &&
    ! run && grep -q "duplicate class" "$work/err" &&
    printf "%s\n" "one" "two" \
        >"$work/tree/testing/proofs/kani/proofs.list" &&
    ! KANI_CLASS=other run && grep -q "KANI_CLASS must" "$work/err"
'

test_done
