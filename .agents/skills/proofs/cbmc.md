# CBMC proofs

The two C harnesses left in `testing/proofs/cbmc/` cover pin names in
an unbuilt C header retained for comparison with the Rust port.
`proofs.list` gives each harness its unwind bound.
`proof-coverage.rst` states the property and input bound.

## Change a harness

1. Read the C function and the existing harness. State the observable
   contract, not the steps the function takes.
2. Put symbolic inputs within the documented bound. Use
   `__CPROVER_assume()` for preconditions and `__CPROVER_assert()` for
   each claim. Include `proof.h` and the C file under test.
3. Run `make proofs-cbmc PROOFS=<name>`. For a failure, use
   `testing/proofs/cbmc/run.sh -v <name>` to read the input and trace.
4. Break the property deliberately, one change at a time for each
   rule its coverage row claims: a bound, comparison or result. Check
   that the proof fails, then restore the code. If it still passes,
   the harness may not state that rule; record the reason. Update the
   matching "CBMC proofs" row with any changed bound.
5. Run `testing/proofs/cbmc/run.sh -r <name>` to check that some
   input reaches each assertion. Give an unreachable claim a reachable
   bound or precondition; if it is intentionally unreachable, state why
   in `testing/proofs/cbmc/unreached.list`. The runner also checks
   related harnesses that compile the same files.

CBMC checks memory accesses and arithmetic as well as the harness's
claims. A fixed bound is part of the claim: an unwinding assertion that
fails means the proof does not hold at that bound. Keep these retained
harnesses on the C header they check. They do not prove the Rust port.

## When a proof is slow or fails

A harness that includes a C file does not prove every function in it.
`goto-instrument --reachable-call-graph <harness.goto>` lists the
functions a built harness can reach. Place a function with no reachable
harness under "Not covered yet" in the coverage page.

A symbolic length makes every access to an array costly. Run separate
fixed lengths when they cover the same set of inputs. Give each loop an
unwind bound large enough for those lengths; never disable the
unwinding assertion. A failed assertion can mean a real bug, a wrong
contract or a missing precondition. Reproduce its concrete input in a
unit test before deciding which.

`run.sh` uses CBMC 5.95.1 with unsigned `char`, as the build does. It
rejects calls without a body. Model an external call only when its
outcomes are needed for the property; state what the model leaves out
in the coverage page. A bug found by a proof gets its own fix commit.
