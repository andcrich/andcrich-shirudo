# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Build a selected shard in dependency order. Each bare name after a
# proof in proofs.list is a proof_for_contract prerequisite. The optional
# timeout=SECONDS field overrides the default for that proof.

FILENAME == ARGV[1] {
    contract[$1] = $3
    stubs[$1] = $4
    next
}
FILENAME == ARGV[2] {
    if (!NF || $1 ~ /^#/) next
    if (known[$1]++) fail("duplicate proof " $1)
    for (i = 2; i <= NF; i++) {
        if ($i ~ /^#/) break
        if ($i ~ /^timeout=/) {
            value = substr($i, 9)
            if (timeouts[$1] != "") fail("duplicate timeout for " $1)
            if (value !~ /^[0-9]+$/ || value !~ /[1-9]/)
                fail($1 " has invalid timeout " $i)
            else timeouts[$1] = value
        } else if ($i ~ /=/) {
            fail($1 " has unknown option " $i)
        } else {
            deps[$1] = deps[$1] " " $i
        }
    }
    next
}
FILENAME == ARGV[3] {
    if (NF) selected[++count] = $1
    next
}
function fail(message) {
    print "kani: " message > "/dev/stderr"
    failed = 1
}
function visit(name,    n, parts, i) {
    if (!known[name]) { fail("unknown harness " name); return }
    if (state[name] == 1) { fail("contract proof cycle at " name); return }
    if (state[name] == 2) return
    state[name] = 1
    n = split(deps[name], parts, " ")
    for (i = 1; i <= n; i++) visit(parts[i])
    state[name] = 2
    print name, (contract[name] != "-" || stubs[name] != "-" ? "contract" : "plain"), \
        (timeouts[name] != "" ? timeouts[name] : "-")
}
END {
    for (name in known) {
        n = split(deps[name], parts, " ")
        for (i = 1; i <= n; i++) {
            if (!known[parts[i]]) fail(name " needs unknown proof " parts[i])
            else if (contract[parts[i]] == "-")
                fail(name " needs non-contract proof " parts[i])
        }
        if (stubs[name] != "-") {
            if (n == 0) fail(name " uses stub_verified without a contract proof")
            m = split(stubs[name], targets, ",")
            for (j = 1; j <= m; j++) {
                found = 0
                for (i = 1; i <= n; i++)
                    if (contract[parts[i]] == targets[j]) found = 1
                if (!found) fail(name " has no contract proof for " targets[j])
            }
        }
    }
    if (failed) exit 1
    for (i = 1; i <= count; i++) visit(selected[i])
    if (failed) exit 1
}
