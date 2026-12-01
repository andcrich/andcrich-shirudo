#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Run one shard of the Kani harnesses. KANI_PROOFS selects named harnesses
# for a local run; hosted CI selects normal proofs by KANI_CLASS.

set -eu
cd "$(dirname "$0")/../../.."
version=$(cat testing/proofs/kani/version)
installed=$(cargo kani --version | sed -n 's/^Kani Rust Verifier \([^ ]*\).*/\1/p')
[ "$installed" = "$version" ] || {
    printf 'kani: need version %s, found %s\n' "$version" "$installed" >&2
    exit 1
}
shard=${1:-1}
total=${2:-1}
case "$shard:$total" in
    *[!0-9:]*|:*|*:) echo 'kani: shard and total must be positive numbers' >&2; exit 1 ;;
esac
[ "$shard" -ge 1 ] && [ "$total" -ge "$shard" ] || {
    echo 'kani: shard must be between 1 and total' >&2
    exit 1
}
kani_mem_kib=${KANI_MEM_KIB-14680064}
kani_timeout=${KANI_TIMEOUT-600}
kani_class=${KANI_CLASS-normal}
case "$kani_class" in
    normal|large) ;;
    *) echo "kani: KANI_CLASS must be normal or large" >&2; exit 2 ;;
esac
positive_integer() {
    case "$2" in
        ''|*[!0-9]*) ;;
        *) [ "$2" -gt 0 ] 2>/dev/null && return 0 ;;
    esac
    printf 'kani: %s must be a positive integer\n' "$1" >&2
    exit 2
}
positive_integer KANI_MEM_KIB "$kani_mem_kib"
positive_integer KANI_TIMEOUT "$kani_timeout"
mkdir -p build/kani
# A shard owns its plan files even when other shards share the checkout.
run_dir=$(mktemp -d build/kani/run.XXXXXXXX)
trap 'rm -rf "$run_dir"' EXIT
# Proofs belong in kani.rs modules, where their module path is known.
if find rust/src -name '*.rs' ! -name kani.rs -exec grep -lE '#\[kani::(proof|proof_for_contract)' {} + |
    grep . >"$run_dir/unlisted-source.list"; then
    cat "$run_dir/unlisted-source.list" >&2
    echo 'kani: proof outside a kani.rs module' >&2
    exit 1
fi
# Every source harness must be named by the run list. Keep its module path
# for --exact, which otherwise matches another harness with the same suffix.
find rust/src -name kani.rs | while IFS= read -r source; do
    module=${source#rust/src/}
    module=${module%/kani.rs}
    module=$(printf '%s' "$module" | sed 's|/|::|g')
    awk -v module="$module" '
        function target(line) {
            sub(/^[^(]*\(/, "", line)
            sub(/\).*/, "", line)
            sub(/^.*::/, "", line)
            return line
        }
        /#\[kani::proof_for_contract\(/ {
            proof = 1; contract = target($0); next
        }
        /#\[kani::proof\]/ { proof = 1; next }
        /#\[kani::stub_verified\(/ {
            stubs = stubs ? stubs "," target($0) : target($0); next
        }
        proof && /^fn [A-Za-z0-9_]+\(/ {
            name = $2; sub(/\(.*/, "", name)
            print name, module "::proofs::" name, \
                contract ? contract : "-", stubs ? stubs : "-"
            proof = 0; contract = ""; stubs = ""
        }
    ' "$source"
done | sort >"$run_dir/source.names"
awk '{ print $1 }' "$run_dir/source.names" | sort >"$run_dir/source.list"
awk 'NF && $1 !~ /^#/ { print $1 }' testing/proofs/kani/proofs.list | sort >"$run_dir/declared.list"
if ! diff -u "$run_dir/source.list" "$run_dir/declared.list"; then
    echo 'kani: source harnesses differ from proofs.list' >&2
    exit 1
fi
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$PWD/build/kani/target}
if [ -n "${KANI_PROOFS:-}" ]; then
    printf '%s\n' $KANI_PROOFS >"$run_dir/requested.list"
else
    awk -v wanted="$kani_class" '
        NF && $1 !~ /^#/ {
            class = "normal"
            for (i = 2; i <= NF; i++)
                if ($i == "class=large") class = "large"
            if (class == wanted) print $1
        }
    ' testing/proofs/kani/proofs.list >"$run_dir/requested.list"
fi
awk -v shard="$shard" -v total="$total" \
    '((NR - 1) % total + 1) == shard { print }' \
    "$run_dir/requested.list" >"$run_dir/shard.list"
# A selected proof includes its contract proofs, even when they belong to
# another CI shard. A failed prerequisite stops the run before its user.
awk -f testing/proofs/kani/plan.awk "$run_dir/source.names" \
    testing/proofs/kani/proofs.list "$run_dir/shard.list" >"$run_dir/plan.list"
ran=0
while read -r proof mode proof_timeout proof_mem proof_unwindset proof_solver; do
    duration=$kani_timeout
    [ "$proof_timeout" = - ] || duration=$proof_timeout
    limit=$kani_mem_kib
    [ "$proof_mem" = - ] || limit=$proof_mem
    positive_integer "timeout for $proof" "$duration"
    positive_integer "memory limit for $proof" "$limit"
    full_name=$(awk -v name="$proof" '$1 == name { print $2 }' "$run_dir/source.names")
    set -- -Z stubbing
    [ "$mode" != contract ] || set -- "$@" -Z function-contracts
    [ "$proof_solver" = - ] || set -- "$@" --solver "$proof_solver"
    set -- "$@" --harness "$full_name" --exact
    if [ "$proof_unwindset" = - ]; then
        set -- "$@" --default-unwind 16
    else
        # Kani rejects its unwind flag alongside CBMC unwind arguments.
        # Pass both bounds to CBMC; --cbmc-args must come last.
        set -- "$@" -Z unstable-options --cbmc-args \
            --unwind 16 --unwindset "$proof_unwindset"
    fi
    start=$(date +%s)
    proof_log="$run_dir/$proof.log"
    # Limit each proof so it fits on a CI runner.
    proof_ok=0
    if (cd rust && ulimit -v "$limit" &&
        timeout -k 15s "${duration}s" cargo kani "$@") \
            >"$proof_log" 2>&1; then
        proof_ok=1
    fi
    cp "$proof_log" "build/kani/$proof.log"
    if [ "$proof_unwindset" != - ]; then
        # Compiler-generated loop IDs can change. Check the trace even
        # after a failed run, when the name drift might cause a timeout.
        if ! awk -v bounds="$proof_unwindset" -v proof="$proof" '
            BEGIN {
                n = split(bounds, entries, ",")
                for (i = 1; i <= n; i++) {
                    name = entries[i]
                    sub(/:[0-9]+$/, "", name)
                    wanted[i] = name
                }
            }
            $1 == "Unwinding" && $2 == "loop" {
                seen[$3] = 1
            }
            END {
                for (i = 1; i <= n; i++)
                    if (!seen[wanted[i]]) {
                        printf "kani: %s has stale unwindset loop %s\n", \
                            proof, wanted[i] > "/dev/stderr"
                        stale = 1
                    }
                exit stale ? 1 : 0
            }
        ' "$proof_log"; then
            exit 1
        fi
    fi
    if [ "$proof_ok" -eq 1 ]; then
        # Kani exits successfully when assertions hold even if a cover is
        # unsatisfiable or unreachable. Require every declared cover.
        if ! awk '
            /^[[:space:]]*\*\* [0-9]+ of [0-9]+ cover properties satisfied/ {
                if ($2 != $4) bad = 1
            }
            END { exit bad ? 1 : 0 }
        ' "$proof_log"; then
            cat "$proof_log"
            printf 'kani: %s has an unsatisfied cover\n' "$proof" >&2
            exit 1
        fi
        elapsed=$(($(date +%s) - start))
        printf 'kani: %s holds (%ss)\n' "$proof" "$elapsed"
    else
        cat "$proof_log"
        printf 'kani: %s failed\n' "$proof" >&2
        exit 1
    fi
    ran=$((ran + 1))
done <"$run_dir/plan.list"
printf 'kani: %s harnesses hold in shard %s/%s\n' "$ran" "$shard" "$total"
