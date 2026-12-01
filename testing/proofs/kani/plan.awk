# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# Build a selected shard in dependency order. Each bare name after a
# proof in proofs.list is a proof_for_contract prerequisite. The optional
# timeout=SECONDS and mem=KIB fields override the defaults. class=large
# selects a proof for a manual large-proofs run. unwindset=LOOP:COUNT
# sets per-loop bounds, and solver=NAME selects a CBMC solver.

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
        } else if ($i ~ /^mem=/) {
            value = substr($i, 5)
            if (memory[$1] != "") fail("duplicate memory limit for " $1)
            if (value !~ /^[0-9]+$/ || value !~ /[1-9]/)
                fail($1 " has invalid memory limit " $i)
            else memory[$1] = value
        } else if ($i ~ /^class=/) {
            value = substr($i, 7)
            if (classes[$1] != "") fail("duplicate class for " $1)
            if (value != "normal" && value != "large")
                fail($1 " has invalid class " $i)
            else classes[$1] = value
        } else if ($i ~ /^unwindset=/) {
            value = substr($i, 11)
            if (unwindsets[$1] != "") fail("duplicate unwindset for " $1)
            if (!valid_unwindset(value, $1))
                fail($1 " has invalid unwindset " $i)
            else unwindsets[$1] = value
        } else if ($i ~ /^solver=/) {
            value = substr($i, 8)
            if (solvers[$1] != "") fail("duplicate solver for " $1)
            if (value != "bitwuzla" && value != "cadical" &&
                value != "cvc5" && value != "kissat" &&
                value != "minisat" && value != "z3")
                fail($1 " has invalid solver " $i)
            else solvers[$1] = value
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
function valid_unwindset(value, name,    n, entries, i, m, fields, key) {
    n = split(value, entries, ",")
    if (n == 0) return 0
    for (i = 1; i <= n; i++) {
        m = split(entries[i], fields, ":")
        if (m != 2 || fields[1] !~ /^[A-Za-z_][A-Za-z0-9_.$-]*$/ ||
            fields[2] !~ /^[0-9]+$/ || fields[2] !~ /[1-9]/)
            return 0
        key = name SUBSEP fields[1]
        if (seen_loop[key]++) return 0
    }
    return 1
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
        (timeouts[name] != "" ? timeouts[name] : "-"), \
        (memory[name] != "" ? memory[name] : "-"), \
        (unwindsets[name] != "" ? unwindsets[name] : "-"), \
        (solvers[name] != "" ? solvers[name] : "-")
}
END {
    for (name in known) {
        if (classes[name] != "large" && memory[name] != "" && memory[name] + 0 > 14680064)
            fail(name " needs class=large for a memory limit above 14 GiB")
        n = split(deps[name], parts, " ")
        for (i = 1; i <= n; i++) {
            if (!known[parts[i]]) fail(name " needs unknown proof " parts[i])
            else if (contract[parts[i]] == "-")
                fail(name " needs non-contract proof " parts[i])
            else if (classes[name] != "large" && classes[parts[i]] == "large")
                fail(name " needs a large proof in a normal shard: " parts[i])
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
