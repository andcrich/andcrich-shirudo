..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: shirudo contributors

Proofs
======

A test checks the inputs someone thought of, and a fuzz target the ones it
happens to find. shirudo's proofs check all of them, in three ways that
complement each other:

- `Kani <https://model-checking.github.io/kani/>`_ checks production
  Rust against bounded input contracts. Its harnesses live beside the
  code and run only under ``cfg(kani)``.
- `CBMC <https://www.cprover.org/cbmc/>`_ checks the unbuilt C header
  ``util/paths.h``, which no Shirudo build includes. Its two harnesses
  call the pin-name functions with symbolic inputs and check their
  results within stated bounds.
- `Lean 4 <https://lean-lang.org/>`_ proves properties of models for
  every input under explicit assumptions. Lean reads neither the Rust
  nor the C implementation. A Kani or CBMC comparison harness links a
  model to production code within the harness's bound, where one exists.

A bounded harness asserts the behavior required of production code for
every input within its stated bound. CBMC also checks C memory accesses
and arithmetic. Kani checks Rust panics and the assertions its harness
reaches, including assertions around unsafe code. A modeled file, TPM
or network call proves only the model of that call; integration tests
cover the real boundary. :doc:`proof-coverage` states each bound and
records where a model is used.

.. _existing-proof-specifications:

Specifications
--------------

Kani and CBMC harnesses and Lean theorems state the properties
under proof. To validate a specification, developers
need to compare the stated property with the standard or requirement
it represents and check that its assumptions allow the inputs and
failures the requirement is meant to handle. A passing example shows
that a check can accept an input. A counterexample to a variant shows
that the property catches a specific failure.

:doc:`proof-coverage` gives each proof's property, input bound and
assumptions. Its :ref:`Lean 4 proofs <lean-proof-coverage>` section
records bounded comparisons and where a model follows production code
only by review.

.. note::

   Language models helped derive the formal specifications. They have
   not yet been validated, unless otherwise noted.

The groups below explain where those properties come from, including
standards, shirudo format rules, function contracts, and protocol
requirements. A local function contract may be stated
directly in the harness assertion. A model assumption limits the claim
a theorem makes.

.. _specifications-strings:

Strings, hex, paths, and file I/O
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`Kani proof coverage <kani-coverage-strings>`;
:ref:`CBMC proof coverage <cbmc-coverage-strings>`;
:ref:`Lean 4 proof coverage <lean-coverage-strings>`

`Unicode Table 3-7 <https://www.unicode.org/versions/Unicode16.0.0/core-spec/chapter-3/>`__
defines the valid UTF-8 sequences. Local function contracts define
number parsing and range checks, text sanitizing, string and token
operations, reversible hex and pin-name encodings, and bounded path
construction. The :doc:`/reference/formats/beefile` defines ``*``
and ``?`` for the last component of a policy path. The upatch
format requires the last component when it holds a wildcard.
The file I/O contract preserves complete lines and restores
that boundary on modeled append failures.

The wildcard Kani harness evaluates that definition at each position
of a pattern and a name, then compares it with the Rust matcher. Other
Kani harnesses check the bounded Rust number, text, hex, path and
I/O contracts. CBMC checks pin-name conversion in the unbuilt
``util/paths.h`` header. Lean models define number, hex and pin-name
properties; comparison proofs
link each model to production code only at the bounds listed in
:doc:`proof-coverage`.

.. _specifications-json:

JSON
~~~~

.. rst-class:: section-link

:ref:`Kani proof coverage <kani-coverage-json>`;
:ref:`Lean 4 proof coverage <lean-coverage-json>`

`ECMA-404 <https://ecma-international.org/publications-and-standards/standards/ecma-404/>`__
supplies the grammar. shirudo's reader and writer
contracts define UTF-8 handling, NUL rejection, field types,
duplicate keys, and size and depth limits. The round-trip contract
requires agreement on decoded text. Local writer contracts govern
lossy replacement, buffer growth, errors, and container nesting.

The Lean JSON model defines string decoding and writing and proves
a round trip for its model. Kani checks typed field dispatch, compares
the Rust writer with a byte model of Lean's ``writeBody``, and checks
the reader and writer together at the bounds in
:ref:`Kani proof coverage <kani-coverage-json>`. The full reader and
document contracts remain open.

.. _specifications-packages:

Packages, archives, and Beefiles
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`Kani proof coverage <kani-coverage-packages>`;
:ref:`Lean 4 proof coverage <lean-coverage-packages>`

`SemVer 2.0.0 <https://semver.org/spec/v2.0.0.html>`__ defines valid
versions and their precedence. The
`tar format <https://www.gnu.org/software/tar/manual/html_node/Standard.html>`__
supplies field encoding, checksums, and padding. shirudo requires
extracted members to stay
within their destination. The :doc:`/reference/formats/bpm-formats`
and :doc:`/reference/formats/beefile` rules define names, values,
tables, targets, and how build targets and paired upatch files
correspond to archive members.

Kani harnesses check bounded version, archive, TAR and Beefile
properties. Lean models define version and archive-path rules. The
coverage tables name the bounds and any model-to-Rust comparisons.

.. _specifications-registry:

Registry, index, and package state
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`Kani proof coverage <kani-coverage-registry>`

`HTTP authentication <https://www.rfc-editor.org/rfc/rfc9110.html#section-11>`__
defines the authentication challenge. The
`OCI Distribution Specification <https://github.com/opencontainers/distribution-spec/blob/v1.1.1/spec.md>`__
describes registry requests and responses. The
`OCI descriptor specification <https://github.com/opencontainers/image-spec/blob/v1.1.1/descriptor.md>`__
defines descriptor fields.
Local contracts govern which values shirudo accepts, response buffer
limits and errors, and package-state entries. The
:doc:`signed index format </reference/formats/bpm-formats>`
requires the writer and reader to agree on entries and rejects
replacing an existing version with different content.

Kani harnesses check bounded OCI authentication challenge parsing.
The registry index writer and reader, package-state changes and their
round trip have no production proof yet.

.. _specifications-package-tree:

Package tree
~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`Kani proof coverage <kani-coverage-package-tree>`;
:ref:`Lean 4 proof coverage <lean-coverage-package-tree>`

The :doc:`/reference/formats/upatch-tree` defines
publication formats, selectors, and ordering across generations.
Signer selection and segment traversal follow shirudo's protocol
rules. Selector properties relate
the publisher's disjointness and coverage checks to node matching.
Sync and recovery govern how the pending record, measurement,
logs, and cursor change across interruptions. Treating a TPM extend
and its eventlog append as one write is a Lean model assumption.

Lean models define selector relations and the sync state transitions.
Kani checks publication ordering, predecessor selection, walk limits,
and the selector config lookup within the stated bounds. A proof linking
the Rust sync command to the Lean transition model remains open.

.. _specifications-attestation:

Attestation, event logs, and TPM
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`Kani proof coverage <kani-coverage-attestation>`;
:ref:`Lean 4 proof coverage <lean-coverage-attestation>`

The `TPM wire formats <https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification>`__
govern accepted structures and field bounds. TPM and shirudo protocol
rules govern the inputs to hashing, key derivation, and signature
checking. Certificate vouching and attestation record parsing
follow shirudo's formats. Its replay requirements relate
:doc:`event records </reference/eventlog>` to the measured set and
the :doc:`certified register </internals/measurement-register>`.
The replay theorems depend on their stated hash assumptions.
``passes_witness`` in
:src:`testing/proofs/lean4/Shirudo/AttestReplay.lean` gives a case
that passes the modeled checks.

Kani harnesses check bounded PCR value and name-digest parsing,
eventlog record framing, TPM ECDSA signature parsing, the qualified
attestation signer name and the signature-verification call.
Lean models represent events as typed records and register replay as
hash extensions over their encodings. Other TPM wire structures and a
production Rust replay bridge remain outside those harnesses.

.. _specifications-config:

Config activation and system inputs
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`Lean 4 proof coverage <lean-coverage-config>` :ref:`Kani coverage <kani-coverage-config>`

Linux interfaces supply the
`dm-verity <https://docs.kernel.org/admin-guide/device-mapper/verity.html>`__,
kernel, and device input formats, including
`devlink netlink attributes <https://docs.kernel.org/netlink/specs/devlink.html>`__.
shirudo's :doc:`config and bootstrap rules </internals/config-images>`
govern boot paths, certificates, authentication
values, and which hostnames it accepts. Its evidence protocol
requires agreement with the activation journal and the measured
register. The :doc:`/security/threat-model` explains when a pending
activation blocks commands. ``retry_extends_twice`` in
:src:`testing/proofs/lean4/Shirudo/ConfigActivation.lean` gives
a failure trace for a variant that retries an extension.

The Lean model defines activation as transitions over the journal,
selected config and TPM state. Bounded Kani checks link its event-order
relation to the Rust journal. Further harnesses check bootstrap paths,
device-mapper names and device numbers, and kernel release matching.
Kani also checks the config image's superblock layout and hash-tree
size, and the hash input for the event that measures a config root.
The full activation transitions remain outside those checks.

.. _specifications-upatch:

Upatch format, metadata, and writers
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`Kani proof coverage <kani-coverage-upatch>`;
:ref:`Lean 4 proof coverage <lean-coverage-upatch>`

shirudo's
:doc:`/reference/formats/upatch-format` defines which
header, section, decoder, policy, and attach metadata fields are
accepted and what the writers and readers must agree on. The
`BPF instruction set <https://www.rfc-editor.org/rfc/rfc9669.html>`__
and `BTF format <https://docs.kernel.org/bpf/btf.html>`__ supply rules
for loader inspection and type decoding. Local contracts bound reads
and results, including serializer chunks. shirudo's lifecycle
requirements relate pinned
links, archived payloads, boot restore, and recorded measurements.
``undo_pass_needs_lock`` in
:src:`testing/proofs/lean4/Shirudo/UpatchLoad.lean` gives a
counterexample for cleanup without the lock.

The Lean model defines lifecycle transitions over pins, archives
and measurement records. The binary layout readers and writers and the
Rust lifecycle implementation do not yet have corresponding bounded
proofs.

.. _specifications-cli:

CLI, status, logging, and telemetry
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

See :doc:`proof-coverage` for work not covered by a proof.

Local function contracts define
option parsing and command suggestions, verdict and condition
precedence, log escaping, and how keepalive snapshots are collected.
The :doc:`/reference/formats/keepalive` format governs report fields
and packing. `RFC 9110 <https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.2>`__
supplies the HTTP header token rules. shirudo sets the retry delay cap.

These rules state the behavior to check. No current Kani or CBMC
harness proves the Rust CLI, status, logging or telemetry behavior.

Related
-------

.. toctree::
   :titlesonly:

   proof-coverage
   proofs
