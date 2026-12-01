# Kani proofs

Kani checks production Rust for every input within a harness's stated
bound. A harness belongs beside the code it checks in a module gated by
`#[cfg(kani)]`; normal builds do not include it.

## Add a harness

1. State the behavior independently of the implementation. Read the
   corresponding C proof when porting one and keep its input bound or
   increase it. Name the main C function and its ported commit in the
   harness comment, so a reviewer can compare contracts. A comparison
   with a Lean model derives its reference from the Lean definition,
   cited in a comment.
2. Mark the harness `#[kani::proof]`, use `kani::any()` for symbolic
   input and `kani::assume()` only for real preconditions. Assertions
   state the contract. Do not duplicate production logic as the oracle.
3. Add its name to `testing/proofs/kani/proofs.list` and its property,
   bound and source file to `proof-coverage.rst`.
4. Run `make -C testing kani KANI_PROOFS=<name>`. Read
   `build/kani/<name>.log` after a failure. Break one rule at a time
   from its coverage row and confirm the harness detects each change
   before restoring code. A cover check must reach its goal.
5. Run all Kani harnesses and the normal build and lint gates before
   handing back a batch.

`testing/proofs/kani/version` pins the toolchain for the local runner
and CI. The runner caps each proof at ten minutes and 14 GiB by default.
`KANI_TIMEOUT` sets the default seconds and `KANI_MEM_KIB` sets KiB.
`timeout=SECONDS` and `mem=KIB` fields in `testing/proofs/kani/proofs.list`
override one proof's limits. `unwindset=LOOP:COUNT[,LOOP:COUNT]`
sets per-loop CBMC bounds; read loop IDs from the proof log. The runner
reports an ID absent from its unwind trace; also verify the unwinding
assertions. `solver=NAME` selects one proof's solver;
record a non-default choice in its coverage row. `class=large` removes
it from the default
hosted CI shards; `KANI_CLASS=large` selects them for a manual
run on a machine with at least 64 GiB. `KANI_PROOFS`
selects a named proof regardless of class. Large
symbolic allocations or variable length loops can make a solver run out of time:
use fixed lengths that together cover the same bound, or extract a
small production helper in a separate behavior-preserving commit.
A harness that models an OS, TPM, cryptographic or network operation
proves only the modeled state change. Integration and VM tests cover
that boundary.
