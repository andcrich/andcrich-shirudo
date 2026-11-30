#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
# shellcheck disable=SC2016,SC2329 # test_expect_success evaluates the body.
#
# t0012 -- the Kani runner uses each listed timeout and refuses bad ones.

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
            KANI_TIMEOUT=17 testing/proofs/kani/run.sh) \
        >"$work/out" 2>"$work/err"
}

test_expect_success 'the global timeout applies without an override' '
    printf "one\n" >"$work/tree/testing/proofs/kani/proofs.list" &&
    : >"$work/durations" &&
    run &&
    grep -qx 17s "$work/durations" &&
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

test_done
