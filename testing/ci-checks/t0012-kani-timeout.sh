#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
# shellcheck disable=SC2016,SC2329 # test_expect_success evaluates the body.
#
# t0012 -- the Kani runner checks per-proof resource and solver options.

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
if [ "${KANI_NO_TRACE:-0}" != 1 ]; then
    case " $* " in
        *" --unwindset "*)
            printf '%s\n' 'Unwinding loop scan.0 iteration 1' \
                'Unwinding loop decode.1 iteration 1'
            ;;
    esac
fi
exit "${KANI_FAKE_EXIT:-0}"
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

test_expect_success 'per-loop bounds and solver reach Kani in argument order' '
    printf "%s\n" "one unwindset=scan.0:7,decode.1:3 solver=z3" \
        "two class=large" >"$work/tree/testing/proofs/kani/proofs.list" &&
    : >"$work/calls" &&
    KANI_CLASS=normal run &&
    grep -Fqx "kani -Z stubbing --solver z3 --harness util::proofs::one --exact -Z unstable-options --cbmc-args --unwind 16 --unwindset scan.0:7,decode.1:3" "$work/calls" &&
    printf "%s\n" "one solver=cvc5" "two class=large" \
        >"$work/tree/testing/proofs/kani/proofs.list" &&
    : >"$work/calls" &&
    KANI_CLASS=normal run &&
    grep -Fqx "kani -Z stubbing --solver cvc5 --harness util::proofs::one --exact --default-unwind 16" "$work/calls"
'

test_expect_success 'stale loop names fail even after a Kani error' '
    printf "%s\n" "one unwindset=scan.0:7,missing.0:3" \
        "two class=large" >"$work/tree/testing/proofs/kani/proofs.list" &&
    ! run &&
    grep -Fq "kani: one has stale unwindset loop missing.0" "$work/err" &&
    (KANI_FAKE_EXIT=124; export KANI_FAKE_EXIT; ! run) &&
    grep -Fq "kani: one has stale unwindset loop missing.0" "$work/err" &&
    printf "%s\n" "one unwindset=scan.0:7,decode.1:3" \
        "two class=large" >"$work/tree/testing/proofs/kani/proofs.list" &&
    (KANI_NO_TRACE=1; export KANI_NO_TRACE; ! run) &&
    grep -Fq "kani: one has stale unwindset loop scan.0" "$work/err" &&
    run
'

test_expect_success 'invalid and repeated per-loop bounds are refused' '
    : >"$work/calls" &&
    for option in \
        "unwindset=" "unwindset=scan.0:0" \
        "unwindset=scan.0:no" "unwindset=scan.0:2," \
        "unwindset=scan.0:2,scan.0:3" \
        "unwindset=scan.0:2:3"; do
        printf "%s\n" "one $option" "two class=large" \
            >"$work/tree/testing/proofs/kani/proofs.list" &&
        ! run &&
        grep -q "invalid unwindset" "$work/err" &&
        [ ! -s "$work/calls" ] || return 1
    done &&
    printf "%s\n" "one unwindset=scan.0:2 unwindset=decode.0:3" \
        "two class=large" >"$work/tree/testing/proofs/kani/proofs.list" &&
    ! run &&
    grep -q "duplicate unwindset" "$work/err" &&
    [ ! -s "$work/calls" ]
'

test_expect_success 'unknown and repeated solvers are refused' '
    : >"$work/calls" &&
    printf "%s\n" "one solver=unknown" "two class=large" \
        >"$work/tree/testing/proofs/kani/proofs.list" &&
    ! run &&
    grep -q "invalid solver" "$work/err" &&
    [ ! -s "$work/calls" ] &&
    printf "%s\n" "one solver=z3 solver=cvc5" "two class=large" \
        >"$work/tree/testing/proofs/kani/proofs.list" &&
    ! run &&
    grep -q "duplicate solver" "$work/err" &&
    [ ! -s "$work/calls" ]
'

test_done
