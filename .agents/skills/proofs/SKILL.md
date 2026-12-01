---
name: proofs
description: Runs, writes and debugs shirudo proofs: CBMC for bounded C properties, Kani for bounded Rust properties and Lean 4 for algorithm models. Covers choosing the prover, running the proof tiers, and the coverage page; cbmc.md, kani.md and lean4.md explain each kind. Use when changing code a proof covers, adding a parser or algorithm to prove, investigating a failed proof, or when asked to prove code correct.
---

# Proofs

`Documentation/contribute/testing/proofs.rst` is the how-to, and
`Documentation/contribute/testing/proof-coverage.rst` lists each proof's
property, bound and assumptions and what no proof covers yet. Update
"How the proofs connect" when a Kani or CBMC interface check it names
changes. The Lean tables' "Follows the code" column names bounded
comparisons and the steps checked by review.

`Documentation/contribute/testing/proofs-overview.rst` lists Proof
coverage before the how-to. Its "Specifications" groups match the
Kani, retained CBMC and Lean subsection names and order. Use the same
headings where a corresponding proof group exists. Give the headings
explicit labels and use Sphinx `:ref:` links in both directions between
each specification and its coverage tables, and between matching Kani,
CBMC and Lean tables.

Name the source of each group's properties: a standard or system
interface, a shirudo format or protocol requirement, or a local
contract, including any stated in a harness assertion. Keep one
sentence per group on how those rules become Kani or CBMC assertions,
or Lean definitions and theorems. Keep per-proof properties, bounds and
assumptions in Proof coverage. Distinguish model assumptions from
requirements. Update the overview when a group's scope, sources or
formal properties change. A change to a specification invalidates its
recorded human validation.

When code a proof covers changes, update the harness or Lean model in
the same commit and run it. Kani harnesses live beside Rust code under
`#[cfg(kani)]`; `git grep -n '<function>' rust/src` finds callers and
proofs. The two retained C harnesses live in `testing/proofs/cbmc/`.
Search `git grep -n '<function>()' testing/proofs/lean4` for a Lean
model that follows a changed function by review. Each module's header
names the current Rust or retained C functions it follows; for a Rust
port, it also names the C functions on main at the ported commit.
A new source file gets a proof or an entry under "Files without a
proof"; the docs check rejects a file listed in both places or
neither. Update the coverage row and the overview when a group's
scope, source or formal property changes.

## Choose the prover

CBMC checks the unbuilt C pin-name header within a bound. Kani checks
production Rust within a bound. Lean 4 proves a model of an algorithm for every input,
without reading either implementation. Link a model to Rust with a Kani
comparison proof, or to C with a CBMC comparison proof, where practical.
The coverage page states when correspondence is checked by review alone.

- For a C harness, read [cbmc.md](cbmc.md).
- For a Rust harness, read [kani.md](kani.md).
- For an algorithm model, read [lean4.md](lean4.md).

## Run

```sh
make proofs                                      # CBMC, Kani and Lean 4
make -C testing kani KANI_PROOFS=string_suffix   # one Rust proof
make proofs-cbmc PROOFS=paths-bpffs-name         # one C proof
testing/proofs/cbmc/run.sh -r paths-bpffs-name  # assertion reachability
make proofs-cbmc CHANGED=origin/main..HEAD       # changed C
make proofs-lean4                                # algorithm models
```

The Proofs workflow runs every night on main. Before sending a change,
run the proofs that cover it. `testing/proofs/kani/proofs.list` selects
Kani harnesses, and `testing/proofs/cbmc/proofs.list` selects the two
remaining C harnesses. Both runners save a failed proof's output under
`build/`. The Kani runner limits a harness to ten minutes and 14 GiB by default;
`KANI_TIMEOUT` sets the default seconds and `KANI_MEM_KIB` sets KiB.
`timeout=SECONDS` and `mem=KIB` fields in `testing/proofs/kani/proofs.list`
override one proof's limits. `unwindset=LOOP:COUNT[,LOOP:COUNT]` gives
one proof per-loop CBMC bounds; take loop IDs from its Kani log. The
runner reports IDs missing from the unwind trace; require the unwinding
assertions to pass too. `solver=NAME` selects a
solver for one proof. Document a non-default solver in its coverage row.
`class=large` removes it from the default
hosted CI shards; `KANI_CLASS=large` selects them for a manual
run on a machine with at least 64 GiB. `KANI_PROOFS`
selects a named proof regardless of class. The CBMC
runner has its own memory and time limits. A proof that exceeds its
limit needs a smaller, behavior-preserving helper or a tighter harness,
with the original input bound retained.

`run.sh -r` proves nothing. It has CBMC look for an input that reaches
each assertion the harness files state and fails on one that none
reaches, which holds whatever the code does. It leaves out an assertion
of `false` and the ones `testing/proofs/cbmc/unreached.list` names with
why, and it runs with a proof every other one that compiles the same
harness files. Run it on a proof you add or change; CI does not, and
without a name it checks both retained C proofs. Kani's cover
checks already fail when their goal is not reached.

A real bug is fixed in a commit of its own, with the proof that found it
or a unit test, and the proof commit follows.
