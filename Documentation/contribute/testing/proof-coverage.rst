..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: shirudo contributors

Proof coverage
==============

This page lists the CBMC proofs under :src:`testing/proofs/cbmc/`, the
Kani proofs beside their Rust code, and the Lean 4 proofs under
:src:`testing/proofs/lean4/`, what each one proves and
for which inputs, the source files no proof reads and the parsers no
proof covers yet. The :ref:`Specifications <existing-proof-specifications>`
section explains where the properties come from. :doc:`proofs`
explains how to run and write them. CI
runs every proof every night on main but the CBMC proofs
:src:`testing/proofs/cbmc/ci-skip.list` names, which take hours each:
only a run a developer starts checks those.

How the proofs connect
----------------------

Kani checks production Rust for the inputs in each harness. CBMC checks
retained C for its stated inputs. Lean proves properties of models for
every input under each model's assumptions. The ``Follows the code``
column in `Lean 4 proofs`_ names Kani or CBMC comparisons and the steps
checked by review.

Some Kani harnesses connect components at a bounded input size:

- ``bpm_beefile_member_path`` checks the builder's member path against
  an independent relative-path rule. ``bpm_archive_relative`` checks
  that rule against the archive reader for paths up to ten bytes.
- ``attest_name_digest_verified_nibble`` checks the name parser with
  the real decoder under the verified hex-nibble contract. The direct
  64- to 70-byte join is checked by the length-specific harnesses below.
- ``string_number_model`` and ``hex_encode_model`` compare Rust code
  with the corresponding Lean models at their stated bounds.

Kani proofs
-----------

Kani checks the production Rust code for every input within each
harness's stated bound. The harnesses live beside that code under
``#[cfg(kani)]``. The project runs them with ``make -C testing kani``;
:src:`testing/proofs/kani/proofs.list` names each one.

.. _kani-coverage-strings:

Strings, hex, paths, and file I/O
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-strings>` :ref:`→ CBMC proof coverage <cbmc-coverage-strings>` :ref:`→ Lean 4 proof coverage <lean-coverage-strings>`

.. list-table::
   :header-rows: 1
   :widths: 22 26 18 34

   * - Proof
     - Code
     - Inputs
     - Properties
   * - ``string_glob``
     - ``name_glob_match()`` of :src:`rust/src/text.rs`
     - NUL-free patterns and arbitrary counted names, each 0 to 5 bytes
     - Matches an independent wildcard definition: a literal byte for
       itself, ``?`` for one byte, and ``*`` for any run. The directory
       entries ``.`` and ``..`` never match. Six covers reach literal
       matches, mismatches, both wildcard forms, and dot refusal
   * - ``string_suffix``
     - ``name_has_suffix()`` of :src:`rust/src/text.rs`
     - Names up to 6 bytes, suffixes up to 3
     - True exactly when the last bytes equal the suffix and the name
       has at least one byte before it
   * - ``string_copy``
     - ``strscpy()`` of :src:`rust/src/text.rs`
     - Source and destination lengths up to 8 bytes
     - Exact copy and length on success; partial copy and ``-E2BIG``
       on truncation; terminator when space exists; other bytes unchanged
   * - ``hex_roundtrip``
     - ``encode_into()`` and ``decode()`` of :src:`rust/src/util/hex.rs`
     - Byte strings of every length from 0 to 4
     - Encoding matches ``Shirudo.Hex.encodeByte`` and decodes back
       to the original bytes
   * - ``string_number_model``
     - ``parse_u64()`` and ``parse_x64()`` of :src:`rust/src/text.rs`
     - Up to 4 bytes, any maximum and either base
     - The value of ``Shirudo.Number.valueFrom`` in
       :src:`testing/proofs/lean4/Shirudo/Number.lean`, or the exact
       invalid-input or range error
   * - ``string_leading_digits_22``
     - ``digits()`` of :src:`rust/src/text.rs`
     - Arbitrary text of length 0 to 22
     - Returns the complete initial decimal digit run, ending within
       the slice and before a nondigit when one follows
   * - ``string_u64_22``
     - ``parse_u64()`` of :src:`rust/src/text.rs`
     - Arbitrary text of length 0 to 22 and any maximum
     - Refuses exactly empty or nondigit text with ``-EINVAL``;
       any other refusal is ``-ERANGE``; a result stays within
       the maximum
   * - ``string_u64_value_22``
     - ``parse_u64()`` of :src:`rust/src/text.rs`
     - Arbitrary text of length 0 to 22 and any maximum
     - Exact decimal value and error against a ``u128`` reference,
       including values beyond ``u64``
   * - ``string_x64_22``
     - ``parse_x64()`` of :src:`rust/src/text.rs`
     - Arbitrary text of length 0 to 22 and any maximum
     - Refuses exactly empty or nonhex text with ``-EINVAL``;
       any other refusal is ``-ERANGE``; a result stays within
       the maximum
   * - ``string_x64_value_22``
     - ``parse_x64()`` of :src:`rust/src/text.rs`
     - Arbitrary text of length 0 to 22 and any maximum
     - Exact hexadecimal value and error against an independent
       digit table and a ``u128`` reference
   * - ``string_s64_22``
     - ``parse_s64()`` of :src:`rust/src/text.rs`
     - Arbitrary text of length 0 to 22 and any signed bounds
     - Refuses exactly invalid signed decimal text with ``-EINVAL``;
       a result lies within the bounds and has the text's sign
   * - ``string_s64_value_22``
     - ``parse_s64()`` of :src:`rust/src/text.rs`
     - Arbitrary text of length 0 to 22 and any signed bounds
     - Exact signed value and error against a ``u128`` magnitude
       and ``i128`` range calculation, including overflow
   * - ``string_search``
     - ``find()`` and ``contains()`` of :src:`rust/src/text.rs`
     - Haystacks up to 5 bytes, needles up to 2 bytes
     - The first matching position, including the empty needle; the
       boolean result agrees with whether a position exists
   * - ``string_utf8``
     - ``utf8_width()`` of :src:`rust/src/text.rs`
     - Every 0 to 4 byte prefix, plus an arbitrary fifth byte
     - The width in Unicode Table 3-7; a later byte does not change
       the width determined by the first four
   * - ``string_sanitize``
     - ``sanitize()`` of :src:`rust/src/text.rs`
     - Every byte string of length 0 to 6, with either line mode
     - Keeps printable UTF-8 and permitted line breaks unchanged;
       replaces invalid bytes and controls with question marks;
       leaves bytes after the selected length unchanged
   * - ``hex_encode_alloc``
     - ``encode()`` of :src:`rust/src/util/hex.rs`
     - Every input length from 0 to 8 bytes
     - Allocates exactly twice the input length and writes the lowercase
       high and low digit of every byte
   * - ``hex_decode``
     - ``decode()`` of :src:`rust/src/util/hex.rs`
     - Text up to 16 bytes and output capacity up to 8 bytes
     - Accepts only valid digit pairs when the text is exactly twice the
       output length, and writes the bytes they spell
   * - ``hex_decode_max``
     - ``decode_max()`` of :src:`rust/src/util/hex.rs`
     - Text up to 17 bytes and output capacity up to 8 bytes
     - Accepts exactly even, valid hex within capacity; on success
       writes the decoded prefix and leaves the rest unchanged
   * - ``hex_encode_model``
     - ``encode_into()`` of :src:`rust/src/util/hex.rs`
     - Up to 8 arbitrary bytes
     - Writes the lowercase high and low nibbles from
       ``Shirudo.Hex.encodeByte``
   * - ``hex_is_lower``
     - ``is_lower_hex()`` of :src:`rust/src/util/hex.rs`
     - Every selected length from 0 to 8 arbitrary bytes
     - Accepts exactly when every byte in the slice is a lowercase
       hexadecimal digit, including the empty slice; ignores bytes
       outside the slice
   * - ``hex_digest_one_digit``
     - ``decode_sha256_digest()`` of :src:`rust/src/util/hex.rs`
     - Each of 64 positions, one arbitrary byte among zero digits
     - Decodes a valid digit at that position and rejects an invalid one
   * - ``hex_digest_shape``
     - ``decode_sha256_digest()`` of :src:`rust/src/util/hex.rs`
     - Lengths 0, 6, 7, 8, 70, 71 and 72; one arbitrary prefix byte
     - Requires the exact ``sha256:`` prefix and 64 digits
   * - ``hex_nibble_value``
     - ``nibble()`` of :src:`rust/src/util/hex.rs`
     - Every byte
     - Agrees with an independent model of decimal and either-case
       hexadecimal digits
   * - ``hex_nibble_contract``
     - The ``nibble()`` function contract in
       :src:`rust/src/util/hex.rs`
     - Every byte
     - Proves that its return value matches the digit table model
   * - ``hex_decode_pair_contract``
     - The ``decode_pair()`` function contract in
       :src:`rust/src/util/hex.rs`, with the verified digit contract
     - Every pair of bytes
     - Proves its result matches independent digit table positions
       combined as a base-16 number
   * - ``hex_digest_verified_nibble``
     - ``decode_sha256_digest()`` with ``nibble()`` replaced by its
       separately verified function contract; ``decode()`` and
       ``decode_pair()`` run as written
     - Arbitrary bytes at lengths 0, 6, 7, 8, 70, 71 and 72;
       arbitrary prefix, digits and output index
     - Returns ``-EINVAL`` for a wrong length, prefix or digit;
       otherwise every output byte matches the digit table model.
       Success, first and last invalid digits, and wrong shapes are
       reachable
   * - ``pin_name_one``
     - ``pin_name()`` of :src:`rust/src/util/upatch.rs`
     - Every single byte
     - Replaces a dot with ``~d`` and otherwise copies the byte
   * - ``pin_name_encode``
     - ``pin_name_into()`` of :src:`rust/src/util/upatch.rs`
     - Names up to 8 arbitrary bytes
     - Encodes every dot as ``~d`` and copies every other byte
   * - ``pin_name_decode``
     - ``name_from_pin_into()`` of :src:`rust/src/util/upatch.rs`
     - Pin names up to 8 arbitrary bytes
     - Accepts exactly tilde followed by ``d``; restores dots and
       copies other bytes
   * - ``pin_name_roundtrip``
     - Pin-name slice helpers of :src:`rust/src/util/upatch.rs`
     - Names up to 4 bytes without a tilde
     - A name decodes back after encoding
   * - ``upatch_policy_path_pattern``
     - ``policy_path_valid()`` and ``policy_path_pattern()`` of
       :src:`rust/src/util/upatch.rs`
     - Every path of up to 12 bytes that the policy path
       validator accepts
     - Returns the last component of the input exactly when the path
       holds ``*`` or ``?``; otherwise returns none. Literal paths,
       either wildcard alone, both together and nested paths are
       reachable
   * - ``io_lines``
     - ``last_newline_end()`` of :src:`rust/src/util/io.rs`
     - Text up to 8 arbitrary bytes
     - Returns the position after the last newline, or zero
   * - ``io_append_text``
     - ``append_text()`` of :src:`rust/src/util/io.rs`
     - Text up to 3 arbitrary bytes
     - Removes one final newline; rejects an embedded newline or NUL
   * - ``paths_key_file``
     - ``key_file_size()`` and ``key_file_into()`` of
       :src:`rust/src/util/paths.rs`
     - Directory up to 2 arbitrary bytes, file ``f``
     - Refuses an empty directory or NUL and adds one separator only
       when needed, then copies the file name
   * - ``paths_key_file_parts``
     - ``key_file_size()`` and ``key_file_into()`` of
       :src:`rust/src/util/paths.rs`
     - Directory up to 2 bytes and NUL-free file up to 2 bytes; output capacity 0 to 6
     - Joins the parts with at most one slash when capacity is exact;
       otherwise refuses without changing the output

.. _kani-coverage-json:

JSON
~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-json>` :ref:`→ Lean 4 proof coverage <lean-coverage-json>`

.. list-table::
   :header-rows: 1
   :widths: 22 26 18 34

   * - Proof
     - Code
     - Inputs
     - Properties
   * - ``json_escape_two_code_units``
     - ``Cursor::string()`` of :src:`rust/src/util/json/parse.rs`
     - Every pair of 16-bit ``\u`` code units in either case per
       digit, with eight arbitrary destination bytes
     - A surrogate pair decodes to its UTF-8 scalar. Other nonzero,
       nonsurrogate units decode separately. NUL and lone surrogates
       fail. Success terminates the output and consumes both escapes.
       Any bytes past the terminator or past a decoded prefix on
       failure stay intact
   * - ``json_field_int``
     - ``Parser::value()`` of :src:`rust/src/util/json/parse.rs`
     - Values of 0 to 6 bytes, including leading JSON whitespace
     - Takes an integer prefix with its value and consumes that prefix.
       Fractions and exponents are refused. Null leaves the field
       unseen and its destination intact
   * - ``json_field_bool``
     - ``Parser::value()`` of :src:`rust/src/util/json/parse.rs`
     - Values of 0 to 6 bytes, including leading JSON whitespace
     - Takes exactly the ``true`` and ``false`` prefixes as booleans.
       Null leaves the field unseen and its destination intact
   * - ``json_field_string``
     - ``Parser::value()`` of :src:`rust/src/util/json/parse.rs`
     - Values of 0 to 6 bytes, including leading JSON whitespace,
       with three arbitrary destination bytes and a sentinel case
     - Requires an opening quote and marks the field seen only on
       success, with a terminator in room. Null leaves the field
       unseen and the destination intact. The UTF-8 width rule is
       checked separately
   * - ``json_utf8_width_table``
     - ``utf8_width()`` of :src:`rust/src/util/json/mod.rs`
     - Initial bytes of every available length from 0 to 26
     - Agrees with an independent Unicode Table 3-7 width rule
   * - ``json_emit_fixed_prefix``
     - ``raw_value()`` of :src:`rust/src/util/json/emit.rs`
     - Texts of 0 to 4 bytes in two writes; fixed room from 0 to 7
     - Keeps the longest prefix that leaves room for a terminator,
       reports ``-ENOSPC`` on truncation and preserves bytes past room
   * - ``json_roundtrip_len_4``
     - ``str_value()`` and ``Cursor::string()`` of
       :src:`rust/src/util/json/`
     - Every byte string of length 0 to 4, with arbitrary bytes in
       the writer's 6 times input length plus 3 bytes and in the
       reader's input length plus 1 bytes
     - The reader consumes the whole accepted encoding, writes the
       original bytes and terminator, and preserves the bytes after
       them. The writer's terminator is checked on success. The writer
       preserves bytes beyond its reported prefix and its terminator
       slot. The UTF-8 width rule is checked separately
   * - ``json_emit_string_model_len_4``
     - Strict ``str_value()`` of :src:`rust/src/util/json/emit.rs`
     - Every byte string of length 0 to 4, with a buffer of
       6 times input length plus 3 arbitrary bytes
     - Matches the errors and accepted bytes of the independent
       ``Shirudo.JsonString.writeBody`` model. The terminator is
       checked on success. Bytes beyond the emitter's reported
       prefix and its terminator slot stay intact, including after
       a failed write
   * - ``json_emit_string_lossy_len_4``
     - ``str_lossy()`` of :src:`rust/src/util/json/emit.rs`
     - Every byte string of length 0 to 4
     - Agrees with a hand model of the replacement choice for NUL
       and stray UTF-8 bytes. This is a consistency check; it does
       not prove the decoded text or the output grammar

Against the 12 JSON harnesses on main:

- ``json-escape``: covered at the two-code-unit bound, including
  mixed-case hex digits, NUL, and surrogate errors.
- ``json-roundtrip``: covered at the four-byte input bound.
- ``json-emit-string-model``: covered for the strict writer at the
  four-byte input bound.
- ``json-escape-model``: partial. Destination rooms from 0 to 8,
  an absent destination, ``-ENOSPC``, and comparison with
  ``Shirudo.JsonString.readString`` remain open.
- ``json-emit-string``: partial. The strict writer is checked against
  its model and by round trip. The lossy writer still lacks an
  independent decoder and grammar check.
- ``json-emit-buffer``: partial. Fixed room is checked; growing
  buffers, ``-E2BIG`` and ``-ENOMEM`` remain open.
- ``json-string``: open; no complete six-byte reader contract.
- ``json-string-model``: open; no six-byte comparison with Lean.
- ``json-field``: covered at the six-byte typed-field bound.
- ``json-walk``: open; no document recognizer comparison.
- ``json-limits``: open; no size, depth, callback or duplicate-key proof.
- ``json-emit-nest``: open; no bounded container-sequence proof.

.. _kani-coverage-config:

Config input and journal checks
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-config>` :ref:`→ Lean 4 proof coverage <lean-coverage-config>`

.. list-table::
   :header-rows: 1
   :widths: 22 26 18 34

   * - Proof
     - Code
     - Inputs
     - Properties
   * - ``config_owner_auth_short``
     - ``set_owner_auth()`` of :src:`rust/src/util/config.rs`
     - Every C string of 0 to 16 bytes, any earlier length from 0 to
       256 and any earlier 256-byte buffer
     - Stores a literal passphrase or the bytes of an even ``hex:``
       run. Invalid hex preserves the earlier length and sampled byte.
       Warning formatting and emission, and cleanup of the temporary
       decode buffer, are modeled out; the C harness also stubs warnings
       and checks the stored value, not scratch erasure
   * - ``config_owner_auth_len_255``
     - The same setter
     - 255 bytes containing eight arbitrary non-NUL bytes then
       ``p``, an earlier length of 0 to 256 and any earlier buffer
     - Stores the literal text unless it begins ``hex:``, which the
       following ``p`` bytes make invalid; refusal preserves the value
   * - ``config_owner_auth_len_256``
     - The same setter
     - The same input shape at 256 bytes
     - Stores the longest allowed passphrase; invalid ``hex:`` text
       leaves the value before intact
   * - ``config_owner_auth_len_257``
     - The same setter
     - The same input shape at 257 bytes
     - Refuses the overlong text and the invalid ``hex:`` text without
       changing the earlier value
   * - ``config_owner_auth_len_258``
     - The same setter
     - The same input shape at 258 bytes
     - Refuses the value with the same preserved-state rule
   * - ``config_update_follows``
     - ``event_follows()`` of :src:`rust/src/util/config_update.rs`
     - A zeroed predecessor or any decoded predecessor, and any
       decoded next event: positive sequence at most ``i64::MAX``,
       boot or update kind, and PCR below 16
     - Accepts exactly ``Shirudo.ConfigActivation.Follows`` and
       otherwise returns ``-EUCLEAN``. The TPM boot identity is the
       reset count; restart count, pending state and prefix do not
       affect this relation
   * - ``config_update_same_event``
     - ``same_event()`` of :src:`rust/src/util/config_update.rs`
     - Any two records, including arbitrary unused fields
     - Equal exactly when reset count, sequence, PCR, kind, initial
       value and root agree

   * - ``image_bootstrap_path_valid``
     - ``path_valid()`` of :src:`rust/src/util/image_bootstrap.rs`
     - Every counted byte string of 0 to 8 bytes
     - An accepted path is absolute and beyond the root, without parent
       or interior empty components. Every absolute path of plain
       components is accepted
   * - ``kernel_release_prefix``
     - ``prefix_matches()`` of :src:`rust/src/util/kernel_release.rs`
     - Every pair of counted byte strings of 0 to 8 bytes
     - Matches the empty prefix, or equal prefix bytes that end with
       the release or before a dot, dash or NUL
   * - ``dm_name_short``
     - ``dm_name_ok()`` of :src:`rust/src/util/dm_verity.rs`
     - Names of 0 to 7 bytes
     - Accepts exactly nonempty names of letters, digits, dots,
       underscores or dashes, excluding the two names ``.`` and ``..``
   * - ``dm_name_long``
     - The same name validator
     - Names of 127 or 128 bytes with any first seven bytes and
       ``a`` after them
     - Accepts the 127-byte name exactly when its first seven bytes
       are allowed. Refuses the 128-byte name
   * - ``dm_device_numbers``
     - ``dm_device()`` of :src:`rust/src/util/dm_verity.rs`
     - Tokens of 0 to 7 bytes
     - Accepts exactly two nonempty decimal numbers separated by a
       colon and preserves both in the Linux device number. Refusal
       preserves the output, initialized to bytes of ``0xa5``
   * - ``dm_device_symbolic_output``
     - The same device-number parser
     - Tokens of 0 to 7 bytes and every prior output value
     - The same decision and device encoding. Refusal preserves any
       prior output value

   * - ``config_image_superblock_layout``
     - ``superblock_ok()`` of :src:`rust/src/util/config_image.rs`
     - Every 512-byte header
     - Accepts exactly the verity version and hash type 1 layout, the
       padded SHA-256 algorithm name, two 4096-byte block sizes and
       a 32-byte salt size
   * - ``config_image_hash_blocks``
     - ``hash_blocks()`` of :src:`rust/src/util/config_image.rs`
     - Every 64-bit data block count
     - The superblock plus the sum of the per-level hash blocks for
       1 to 2^28 data blocks, and ``-EFBIG`` otherwise
   * - ``config_measure_event_digest``
     - ``event()`` of :src:`rust/src/util/config_measure.rs`
     - Every event kind and 32-byte root. SHA-256 gives any digest or
       ``-EIO``
     - For boot and update, hashes the config-root tag with its NUL,
       the kind as a big-endian 32-bit integer and the exact root. The
       digest or hash error is returned. Other kinds are refused
       before hashing

The four long-input proofs model out warning formatting, emission and
scratch cleanup, as the short-input proof does.

Against the 10 config harnesses on main:

- ``config-auth``: covered at 0 to 16 bytes with arbitrary prior
  lengths and buffers.
- ``config-auth-long``: the same prior states at 255 to 258 bytes.
- ``config-update-follows``: covered for decoded records with a PCR below
  16 and the zeroed predecessor, including the modeled equality.
- ``config-hosts``: open. The full 0-to-7-byte comparison with the DNS
  and host-list model has not reached a solver verdict.
- ``config-image``: partial. The superblock layout and hash-tree
  sizing are covered. Reading the header and transferring fields
  such as the salt to the returned image remain open.
- ``config-evidence-event``: open; no history-capacity or append proof.
- ``config-evidence-parse``: open; no bounded JSON history parser proof.
- ``config-evidence-roundtrip``: open; no emit-to-parse proof.
- ``config-evidence-verify``: partial. The root event's hash input is
  covered. Replay and quote comparison remain open.
- ``config-evidence-collect``: open; no journal collection proof.

.. _kani-coverage-packages:

Packages, archives, and Beefiles
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-packages>` :ref:`→ Lean 4 proof coverage <lean-coverage-packages>`

.. list-table::
   :header-rows: 1
   :widths: 22 26 18 34

   * - Proof
     - Code
     - Inputs
     - Properties
   * - ``bpm_tar_octal_8``
     - ``octal()`` of :src:`rust/src/util/bpm_package/tar.rs`
     - Every 8-byte checksum field
     - Accepts one run of octal digits with only spaces or NULs around
       it, returning their value; a refusal has no output to change
   * - ``bpm_tar_octal_12``
     - ``octal()`` of :src:`rust/src/util/bpm_package/tar.rs`
     - Every 12-byte size field
     - The same octal rule on the longer tar field
   * - ``bpm_tar_header_bad_checksum``
     - ``header_ok()`` of :src:`rust/src/util/bpm_package/tar.rs`
     - Every 512-byte header with a checksum field that is not octal
     - Rejects before computing or comparing the byte sum
   * - ``bpm_tar_window_sum_0``
     - ``header_window_sum()`` of :src:`rust/src/util/bpm_package/tar.rs`
     - Every 64-byte slice at header offset 0
     - Adds all 64 bytes; none lies in the checksum field
   * - ``bpm_tar_window_sum_64``
     - ``header_window_sum()`` of :src:`rust/src/util/bpm_package/tar.rs`
     - Every 64-byte slice at header offset 64
     - Adds all 64 bytes; none lies in the checksum field
   * - ``bpm_tar_window_sum_116``
     - ``header_window_sum()`` of :src:`rust/src/util/bpm_package/tar.rs`
     - Every 64-byte slice at header offset 116; an extra window
       from the old C proof
     - Adds bytes outside offsets 148 to 155 and counts those eight
       positions as spaces
   * - ``bpm_tar_window_sum_128``
     - ``header_window_sum()`` of :src:`rust/src/util/bpm_package/tar.rs`
     - Every 64-byte slice at header offset 128
     - Adds bytes outside offsets 148 to 155 and counts those eight
       positions as spaces
   * - ``bpm_tar_window_sum_192``
     - ``header_window_sum()`` of :src:`rust/src/util/bpm_package/tar.rs`
     - Every 64-byte slice at header offset 192
     - Adds all 64 bytes; none lies in the checksum field
   * - ``bpm_tar_window_sum_256``
     - ``header_window_sum()`` of :src:`rust/src/util/bpm_package/tar.rs`
     - Every 64-byte slice at header offset 256
     - Adds all 64 bytes; none lies in the checksum field
   * - ``bpm_tar_window_sum_320``
     - ``header_window_sum()`` of :src:`rust/src/util/bpm_package/tar.rs`
     - Every 64-byte slice at header offset 320
     - Adds all 64 bytes; none lies in the checksum field
   * - ``bpm_tar_window_sum_384``
     - ``header_window_sum()`` of :src:`rust/src/util/bpm_package/tar.rs`
     - Every 64-byte slice at header offset 384
     - Adds all 64 bytes; none lies in the checksum field
   * - ``bpm_tar_window_sum_448``
     - ``header_window_sum()`` of :src:`rust/src/util/bpm_package/tar.rs`
     - Every 64-byte slice at header offset 448
     - Adds all 64 bytes; none lies in the checksum field
   * - ``bpm_tar_header_field_bytes_ignored``
     - ``header_matches_sum()`` of :src:`rust/src/util/bpm_package/tar.rs`
     - Every 8-byte checksum field; other header bytes zero
     - The field contributes eight spaces to the whole-header sum
   * - ``bpm_tar_header_field``
     - ``header_ok()`` of :src:`rust/src/util/bpm_package/tar.rs`
     - Every 8-byte checksum field; other header bytes zero
     - Accepts exactly when that field parses to the header sum
   * - ``bpm_name_full``
     - ``name_ok()`` of :src:`rust/src/util/bpm_oci/mod.rs`
     - Every byte string from 0 to 129 bytes
     - Takes 1 to 127 bytes of ASCII letters, digits, dot, underscore
       or dash, with no leading dot
   * - ``bpm_version_full``
     - ``version_ok()`` of :src:`rust/src/util/bpm_oci/mod.rs`
     - Every byte string from 0 to 129 bytes
     - The name rule, also allowing plus
   * - ``bpm_package_name_full``
     - ``package_name_ok()`` of :src:`rust/src/util/bpm_oci/mod.rs`
     - Every byte string from 0 to 129 bytes
     - The name rule with an ASCII letter or digit first
   * - ``bpm_archive_relative``
     - ``archive_rel_ok()`` of :src:`rust/src/util/bpm_package/tar.rs`
     - Every byte string of length 0 to 10 as a name
     - Rejects absolute paths, empty components and ``.`` or ``..``
       components; allows a final slash
   * - ``bpm_package_member_parts``
     - ``package_member_parts_match()`` of
       :src:`rust/src/util/bpm_package/tar.rs`
     - Every name of length 0 to 10 and member of length 0 to 3
     - Checks the first slash, rejects an empty or dot directory, and
       matches exactly the bytes after the slash
   * - ``bpm_package_member_wrapper_some``
     - ``package_member_name_ok()`` of
       :src:`rust/src/util/bpm_package/tar.rs`, with its two helpers stubbed
     - Symbolic three-byte name and one-byte member; each helper returns
       a recorded symbolic decision
     - Passes the exact slices, calls helpers in order, and returns their
       conjunction; all four decision paths are reachable
   * - ``bpm_package_member_wrapper_none``
     - ``package_member_name_ok()`` with the same stubs
     - Symbolic three-byte name and no member
     - Returns false without calling either helper
   * - ``bpm_package_member_full``
     - ``package_member_name_ok()`` of
       :src:`rust/src/util/bpm_package/tar.rs`
     - Every name of length 0 to 10 and member of length 0 to 3
     - Equals the conjunction of independent relative-path and
       first-slash models; acceptance and all three refusals are reachable
   * - ``bpm_upatch_member_kind``
     - ``upatch_member()`` of :src:`rust/src/util/bpm_package/tar.rs`
     - Every byte string of length 0 to 18
     - Classifies by the load and unload suffixes; rejects hidden names
       and names containing NUL
   * - ``bpm_upatch_member_pair``
     - ``upatch_pair()`` of :src:`rust/src/util/bpm_package/tar.rs`
     - Every byte string of length 0 to 18 and output capacity 0 to 26
     - Refuses names without a matching suffix and short buffers;
       otherwise writes the paired name and a terminator, and pairing
       again restores the original name
   * - ``bpm_semver_core``
     - ``parse_core()`` of :src:`rust/src/util/bpm_package/semver.rs`
     - All byte strings up to 11 bytes
     - The three numeric fields follow the SemVer core grammar and have
       exact values; two dots leave at most nine digits in a field, so
       overflow cannot occur at this bound. The offset is after the
       third numeric field; later bytes are not checked here
       (``1.2.3x`` gives offset 5)
   * - ``bpm_semver_prerelease_identifiers``
     - ``identifiers()`` of :src:`rust/src/util/bpm_package/semver.rs`
     - All byte strings up to 11 bytes as prerelease text
     - Takes only nonempty dot-separated ASCII identifiers. A numeric
       identifier cannot have a leading zero
   * - ``bpm_semver_build_identifiers``
     - ``identifiers()`` of :src:`rust/src/util/bpm_package/semver.rs`
     - All byte strings up to 11 bytes as build text
     - Takes only nonempty dot-separated ASCII identifiers, including
       numeric ones with leading zeroes
   * - ``bpm_semver_valid``
     - ``parse()`` of :src:`rust/src/util/bpm_package/semver.rs`
     - All byte strings up to 11 bytes
     - Accepts exactly the SemVer 2.0.0 grammar and returns the exact
       numeric core and prerelease slice. Every accepted version starts
       with a digit and uses only ASCII letters, digits, dots, dashes
       and plus signs. The harness uses models of ``parse_core()`` and
       ``identifiers()``, which the three preceding proofs check
       against those helpers at this bound
   * - ``bpm_beefile_version``
     - ``version_ok()`` of :src:`rust/src/shirudo_build/bpm/build.rs`,
       ``version_ok()`` of :src:`rust/src/util/bpm_oci/mod.rs` and
       ``archive_rel_ok()`` of :src:`rust/src/util/bpm_package/tar.rs`
     - NUL-free versions of length 5 to 9 and a one-byte ASCII
       alphanumeric package name
     - Every builder-accepted version passes the target check, and
       ``<name>-<version>`` is one relative archive component. The
       SemVer stub accepts every string with the necessary character
       rule proved by ``bpm_semver_valid``, including strings the real
       parser rejects, so this implication covers those too
   * - ``bpm_beefile_literal_string``
     - ``parse_string()`` of :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - Every value of length 0 to 12 bytes that starts with a literal
       quote after blanks; capacities 0 to 13
     - Takes bytes up to the first closing quote, allows only blanks
       afterward, and reports length before a missing close when the
       capacity is exceeded
   * - ``bpm_beefile_basic_string``
     - ``parse_string()`` of :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - Every value of length 0 to 12 bytes that starts with a basic
       quote after blanks; capacities 0 to 13
     - Decodes the supported escapes, returns exact bytes and errors,
       and allows only blanks after the closing quote
   * - ``bpm_beefile_string_prefix``
     - ``parse_string()`` of :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - Every value of length 0 to 12 bytes without an opening quote
       after blanks; capacities 0 to 13
     - Refuses the value with ``-EINVAL``
   * - ``bpm_beefile_ignored_value_prefix``
     - ``parse_value()`` of :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - Every value of length 0 to 12 whose first nonblank byte is not
       a quote or ``[``, with capacities 0 to 13
     - Rejects each with ``-EINVAL``; an ordinary invalid prefix is
       reachable. The quoted and bracketed cases have separate proofs
   * - ``bpm_beefile_array_value``
     - ``parse_value()`` of :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - Every value of length 0 to 12 bytes that starts with an array
       bracket after blanks; capacities 0 to 13
     - Takes an array shape only with a closing bracket followed by
       blanks, returning the empty marker, or refuses with ``-EINVAL``
   * - ``bpm_beefile_array_literal_element``
     - ``parse_array_element()`` of
       :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - Every cursor of length 1 to 10 starting with a literal quote,
       including any separator and tail; limit reached or not
     - Checks the value, next cursor, missing close, separator and
       item-limit error against a byte-position model.
       ``-ENAMETOOLONG`` is unreachable at this bound
   * - ``bpm_beefile_array_basic_element``
     - ``parse_array_element()`` of
       :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - Every cursor of length 1 to 10 starting with a basic quote,
       including any separator and tail; limit reached or not
     - Checks escaped quotes, value, next cursor and errors against
       the separately proved basic-string model.
       ``-ENAMETOOLONG`` is unreachable at this bound
   * - ``bpm_beefile_array_element_prefix``
     - ``parse_array_element()`` of
       :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - Every input of length 0 to 10 without an opening quote
     - Refuses it with ``-EINVAL``
   * - ``bpm_beefile_array_count``
     - ``parse_string_array_with()`` of
       :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - Two abstract element results and a limit from 0 to 2, on
       marker input like ``[aa]`` or ``[a!]``
     - Returns two items only when both steps succeed and the limit
       fits; otherwise reports the first step or limit error. An empty
       array is refused
   * - ``bpm_beefile_array_frame_two``
     - ``parse_string_array_with()`` of
       :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - Every byte string of length 0 to 10 and a limit of 1 or 2,
       with each abstract element represented by one ``a`` byte
     - Checks brackets, blanks, item count, empty-array rejection,
       trailing bytes and exact errors against an independent cursor
       model. One and two items, ``-EINVAL`` and ``-E2BIG`` are reachable
   * - ``bpm_beefile_array_raw_span``
     - ``raw_array_element()`` of
       :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - Every cursor of length 0 to 10, with the item limit reached or not
     - Checks closing quotes, escapes, the borrowed quoted span, the
       remaining cursor and errors against an independent escape-state
       model. ``-ENAMETOOLONG`` is unreachable at this bound
   * - ``bpm_beefile_array_trailing_bytes``
     - ``parse_string_array()`` of
       :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - The real one-element array ``["a"]`` and every trailing byte
       string of length 0 to 3
     - Accepts an empty or all-blank tail and rejects every other tail;
       all three outcomes are reachable
   * - ``bpm_beefile_bare_key``
     - ``bare_key()`` of :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - Every byte string of length 0 to 10, with dots on and off
     - Takes nonempty bare components; dotted keys have no empty component
   * - ``bpm_beefile_comment_cut``
     - ``strip_comment()`` of
       :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - Every line of length 0 to 10 bytes
     - Cuts at the first hash outside basic or literal quotes, respecting
       backslash escapes in basic strings
   * - ``bpm_beefile_comment_string_kept``
     - ``parse_string()`` and ``strip_comment()`` of
       :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - Every quoted value of length 0 to 10 accepted by the parser
       with capacity 11, followed by a hash and two arbitrary bytes
     - Comment removal keeps exactly the original accepted value;
       the ten-byte case is reachable
   * - ``bpm_beefile_trim_line``
     - ``trim()`` of :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - Every line of length 0 to 10 bytes
     - Removes only C-locale whitespace from both ends
   * - ``bpm_beefile_fix_id``
     - ``fix_id_ok()`` of :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - Every ID of length 0 to 2 bytes
     - Takes a nonempty run of ASCII letters, digits, dot, underscore,
       colon or dash
   * - ``bpm_beefile_name_matches_registry``
     - ``name_ok()`` of :src:`rust/src/shirudo_build/bpm/beefile.rs`
       and ``package_name_ok()`` of :src:`rust/src/util/bpm_oci/mod.rs`
     - Every byte string of length 0 to 129
     - The Beefile and registry accept exactly the same package names
   * - ``bpm_beefile_table_entries``
     - ``table_slot()`` of :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - Every count from 0 to the 128-entry limit
     - Returns the current slot below the limit and ``-E2BIG`` at it;
       both outcomes are reachable
   * - ``bpm_beefile_table_rodata``
     - ``table_slot()`` of :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - Every count from 0 to the 16-entry limit
     - The same slot and refusal rule for an upatch's rodata
   * - ``bpm_beefile_table_policies``
     - ``table_slot()`` of :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - Every count from 0 to the 64-entry limit
     - The same slot and refusal rule for an upatch's policies
   * - ``bpm_beefile_stray_tables``
     - ``header()`` of :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - The three fixed headers for rodata, policy and tree; no upatch
     - Refuses each sub-table without its parent upatch and counts none
   * - ``bpm_beefile_target_path``
     - ``target_ok()`` of :src:`rust/src/shirudo_build/bpm/beefile.rs`
     - Every byte string of length 0 to 8 as a target path
     - Takes exactly the archive reader's relative paths without a
       final slash
   * - ``bpm_beefile_member_join``
     - ``entry_name()`` of
       :src:`rust/src/shirudo_build/bpm/archive.rs`
     - Every two-byte top name and member of length 0 to 6
     - Produces exactly the top name, one slash and the member bytes
   * - ``bpm_beefile_member_path``
     - The independent relative-path model used by
       ``bpm_archive_relative``
     - Valid two-byte top names and member paths of length
       0 to 6, with no final slash on either part
     - Their joined path satisfies the relative-path rule at every
       resulting length from 3 to 9
   * - ``bpm_beefile_target_add_empty``
     - ``add_target()`` of :src:`rust/src/shirudo_build/bpm/build.rs`
     - Every byte string of length 0 to 4 as a target; empty table
     - Adds a valid target once and counts nothing on refusal
   * - ``bpm_beefile_target_add_one``
     - ``add_target()`` of :src:`rust/src/shirudo_build/bpm/build.rs`
     - Every target and existing path of length 0 to 4
     - Rejects a duplicate or a path above or below the existing one;
       otherwise appends it and keeps the existing entry
   * - ``bpm_beefile_own_members_refused``
     - ``add_target()`` of :src:`rust/src/shirudo_build/bpm/build.rs`
     - The four package-owned names and the ``/a`` child of each, as
       in the old C table proof
     - Refuses all eight with ``-EEXIST`` and counts none; both the
       name and child cases are reachable

.. _kani-coverage-registry:

Registry, index, and package state
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-registry>`

.. list-table::
   :header-rows: 1
   :widths: 22 26 18 34

   * - Proof
     - Code
     - Inputs
     - Properties
   * - ``bpm_oci_trim``
     - ``trim()`` of :src:`rust/src/util/bpm_oci/mod.rs`
     - Every byte string of length 0 to 6; output capacity 0 to 4
     - Removes C-locale blanks on both ends, copies what fits, and
       reports ``-E2BIG`` on truncation
   * - ``bpm_oci_copy_string``
     - ``copy_string()`` of :src:`rust/src/util/bpm_oci/mod.rs`
     - Every byte string of length 0 to 6; output capacity 1 to 4
     - Copies what fits and terminates the output
   * - ``bpm_oci_digest_matches``
     - ``digest_matches()`` of :src:`rust/src/util/bpm_oci/mod.rs`
     - Every byte string of length 0 to 13 as a digest and 0 to 6 as hex text
     - Requires ``sha256:`` and a case-insensitive match of the
       remaining bytes; an empty digest does not match
   * - ``bpm_oci_challenge_scheme``
     - ``challenge_params()`` of :src:`rust/src/util/bpm_oci/auth.rs`
     - Every byte string of length 0 to 17 as a header
     - Accepts only a complete, case-insensitive Bearer scheme and
       returns the exact remaining parameter slice
   * - ``bpm_oci_challenge_field``
     - ``next_challenge_field_with_caps()`` of
       :src:`rust/src/util/bpm_oci/auth.rs`
     - Every byte string of length 0 to 17 as parameters
     - Finds realm, service and scope quoted values, skips unknown
       fields to a comma, or reports a missing quote; all four result
       kinds are reachable; the error is ``-EINVAL`` at this bound
   * - ``bpm_oci_challenge_tiny_field``
     - ``next_challenge_field_with_caps()`` of
       :src:`rust/src/util/bpm_oci/auth.rs`
     - Parameter slices of every length from 0 to 17 bytes, with any byte value;
       realm, service and scope caps of 2, 3 and 1 bytes
     - Matches the byte-position model for each result and slice.
       A missing quote and a value that reaches its cap are both
       reachable errors
   * - ``bpm_oci_challenge_assembly``
     - ``parse_challenge_fields_with()`` of
       :src:`rust/src/util/bpm_oci/auth.rs`
     - Arbitrary parameter bytes of every length from 0 to 17,
       including the NUL-free input domain; each abstract step may
       return any key and value subslice, a strict remainder suffix,
       end or either parser error
     - Returns the exact last slice for each key, rejects an absent
       or empty realm, stops on end, and returns errors unchanged.
       Success after end, a second value replacing the first, skip
       and the length error are reachable
   * - ``bpm_oci_challenge_wrapper_caps``
     - ``parse_challenge_with_caps()`` of
       :src:`rust/src/util/bpm_oci/auth.rs`
     - A fixed 17-byte header; the scheme helper returns no parameters
       or any suffix. Each field step may return any key, any value
       subslice, a strict remainder suffix, end or either error
     - Passes the exact header, Bearer scheme, returned parameter
       slice and caller's three caps. Records each key's last slice
       and checks the result after any number of advancing steps
   * - ``bpm_oci_challenge_wrapper_default``
     - ``parse_challenge()`` of :src:`rust/src/util/bpm_oci/auth.rs`
     - The same stub outcomes through the public entry
     - Passes ``CHALLENGE_CAPS`` to every field step
   * - ``bpm_oci_challenge_scheme_join``
     - ``parse_challenge_with_caps()`` of
       :src:`rust/src/util/bpm_oci/auth.rs`
     - The ``Bearer`` scheme, one space, and 0 to 10 arbitrary bytes;
       realm, service and scope caps of 2, 3 and 1 bytes
     - Uses the real scheme matcher and a model of each field step.
       The stub asserts that every field input has at most 17 bytes
       and receives the 2/3/1 caps. The separate
       ``bpm_oci_challenge_tiny_field`` proof compares the real step
       with the model for every input of 0 to 17 bytes at those caps,
       including result kind, error and slice identity. Each modeled
       step returns a strict suffix or stops. On success, the wrapper
       retains the exact one-byte realm; service and scope cannot fit
       alongside it at this bound. Missing-realm and length errors
       are reachable

.. _kani-coverage-package-tree:

Package tree
~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-package-tree>` :ref:`→ Lean 4 proof coverage <lean-coverage-package-tree>`

.. list-table::
   :header-rows: 1
   :widths: 22 26 18 34

   * - Proof
     - Code
     - Inputs
     - Properties
   * - ``bpm_tree_publication_follows``
     - ``publication_follows()`` of :src:`rust/src/util/bpm_tree.rs`
     - Any signed 64-bit sequence numbers and generations, with or
       without recorded state. Tree IDs and manifest strings are up to
       two bytes, with arbitrary padding after fixed-field terminators
     - Without recorded state, returns ``FOLLOWS_WALK`` exactly when the
       base is nonzero, and zero otherwise. With recorded state, returns
       ``-EINVAL`` for a different tree. For the same tree, returns
       ``-ERANGE`` exactly when the head precedes the cursor, a different
       manifest fails to advance the generation, or a different
       manifest one generation ahead names a nonempty parent other
       than the recorded manifest. On acceptance, returns
       ``FOLLOWS_WALK`` exactly when the base is past the cursor, and
       zero otherwise
   * - ``bpm_tree_segment_precedes``
     - ``segment_precedes()`` of :src:`rust/src/util/bpm_tree.rs`
     - Any signed 64-bit sequence numbers and generations. Tree IDs
       and manifest strings are up to two bytes, with arbitrary
       padding after fixed-field terminators
     - Returns zero exactly for the named sealed predecessor of the
       same tree, with a lower generation and a head equal to the
       successor's positive base. Returns ``-ERANGE`` otherwise
   * - ``bpm_tree_walk_within``
     - ``walk_within()`` of :src:`rust/src/util/bpm_tree.rs`
     - Any signed 64-bit base and cursor
     - Returns ``-EINVAL`` exactly when either number is negative.
       Otherwise, returns ``-E2BIG`` exactly when the base minus the
       cursor exceeds ``MAX_JOIN_OPS`` at cursor zero or
       ``MAX_WALK_OPS`` at a positive cursor. Returns zero within the
       limit
   * - ``bpm_tree_state_options``
     - ``KconfigValues::new()`` and ``find()`` of
       :src:`rust/src/util/bpm_tree_state.rs`
     - Two selector keys and one lookup key, each 0 to 2 bytes;
       the production 128-slot index
     - Returns the first matching pair or none, including duplicate
       keys and distinct keys whose first hash slot collides

.. _kani-coverage-attestation:

Attestation, event logs, and TPM
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-attestation>` :ref:`→ Lean 4 proof coverage <lean-coverage-attestation>`

.. list-table::
   :header-rows: 1
   :widths: 22 26 18 34

   * - Proof
     - Code
     - Inputs
     - Properties
   * - ``tpm_attest_signer_name``
     - ``attest_signer()`` of :src:`rust/src/util/tpm_wire/mod.rs`
     - Every 34-byte attestation key name and attestation with a signer
       length from 0 to 34. Other fields and pointer addresses vary
       independently. SHA-256 returns any digest or ``-EIO``
     - Hashes the endorsement hierarchy handle followed by the whole
       key name, then accepts the signer exactly when its 34 bytes are
       ``0x000b`` followed by that digest; propagates hash failure
   * - ``tpm_attest_signature``
     - ``attest_verify()`` of :src:`rust/src/util/tpm_wire/mod.rs`
     - Every attestation of 0 to 16 bytes and signature of 0 to 72
       bytes; SHA-256 returns any digest or ``-EIO``, and ECDSA
       verification returns any verdict
     - Rejects a malformed TPMT_SIGNATURE with ``-EBADMSG`` without
       hashing or verifying. A well-formed ECDSA/SHA-256 signature passes
       its r and s and the hash of the whole attestation to the
       verifier, and maps ``-EINVAL`` to ``-EKEYREJECTED``. Together
       with ``tpm_attest_signer_name``, this covers main's
       ``tpm-signer`` harness
   * - ``attest_fields``
     - ``record_word()`` of :src:`rust/src/util/attest.rs`
     - All byte strings up to 16 bytes
     - Accepts only lowercase ASCII letters and underscores
   * - ``attest_pcr_value``
     - ``parse_pcr_value()`` of :src:`rust/src/util/attest.rs`
     - All byte strings up to 6 bytes
     - Accepts a decimal PCR from 0 to 23, then an equals sign and any
       value text, returning its PCR and the exact value slice
   * - ``attest_pcr_bad_index``
     - ``store_pcr_value()`` of :src:`rust/src/util/attest.rs`
     - Every invalid 64-bit index, with any value field
     - Refuses before decoding and leaves the present-PCR mark unchanged
   * - ``attest_pcr_mark_and_isolation``
     - ``store_pcr_value()`` of :src:`rust/src/util/attest.rs`
     - Every valid index, a distinct slot and byte position; the decoder
       may return success or failure and write any 32 bytes
     - Passes the selected slot to the decoder, changes only that slot,
       and sets the mark only when decoding succeeds
   * - ``attest_pcr_real_each_index``
     - ``store_pcr_value()`` of :src:`rust/src/util/attest.rs`
     - Every valid index, with a fixed 64-digit ``a`` value
     - The real decoder writes 32 ``aa`` bytes to that slot and sets
       only its mark; the C-string scan uses a full-text stub whose
       relation to the real scan remains open
   * - ``attest_pcr_value_bytes``
     - ``store_pcr_value()`` of :src:`rust/src/util/attest.rs`
     - One arbitrary hex pair at any of 32 positions; any checked byte
     - With the 64-digit scan stubbed to full non-NUL text, the real
       decoder stores the pair's value in the right byte and leaves
       the other bytes zero; the scan-stub relation remains open
   * - ``attest_pcr_cstr_full``
     - ``cstr()`` of :src:`rust/src/text.rs`
     - Any 65-byte field with no NUL in its first 64 bytes and a NUL
       at byte 64
     - The real scan returns the first 64 bytes
   * - ``attest_pcr_full_digest``
     - ``store_pcr_value()`` of :src:`rust/src/util/attest.rs`
     - Every 32-byte digest, with an independent case choice for each
       of its 64 hex digits; any initial present-PCR mark
     - With the full-text scan stub, the real decoder stores all 32
       exact bytes at index zero and sets its mark; the scan-stub
       relation remains open
   * - ``attest_pcr_arbitrary_nonzero``
     - ``store_pcr_value()`` of :src:`rust/src/util/attest.rs`
     - Every 64-byte field with no NUL, including non-hex bytes
     - With the full-text scan stub, the real decoder accepts exactly
       the fields admitted by the independent Lean-cited digit model;
       it sets the mark only on success and writes the modeled byte
       at any selected position
   * - ``attest_pcr_cstr_nul``
     - ``cstr()`` of :src:`rust/src/text.rs`
     - Any 65-byte field with a NUL at any position before byte 64
     - The real scan returns a prefix shorter than 64 bytes
   * - ``attest_pcr_arbitrary_nul``
     - ``store_pcr_value()`` of :src:`rust/src/util/attest.rs`
     - Any 65-byte field with a NUL before byte 64; the scan stub may
       return any prefix shorter than 64 bytes
     - The real decoder rejects every short prefix without writing
       the output or changing the mark; the scan-stub relation remains open
   * - ``attest_pcr_bad_digit``
     - ``store_pcr_value()`` of :src:`rust/src/util/attest.rs`
     - A non-hex ``g`` at any of the 64 digit positions
     - Refuses and leaves the present-PCR mark unchanged
   * - ``attest_pcr_bad_length``
     - ``store_pcr_value()`` of :src:`rust/src/util/attest.rs`
     - Every length from 0 to 65 except 64, with zero digits
     - Refuses and leaves the present-PCR mark unchanged
   * - ``attest_pcrs``
     - ``parse_pcrs()`` of :src:`rust/src/util/attest.rs`
     - Every text up to 6 arbitrary bytes
     - Accepts comma-separated decimal PCRs from 0 to 23 and returns
       the corresponding bit mask
   * - ``attest_name_digest_one_digit``
     - ``parse_name_digest()`` of :src:`rust/src/util/attest.rs`
     - Each of 64 digest positions, one arbitrary byte among zeros;
       name ``n``
     - Decodes the digit at that position or rejects an invalid one
   * - ``attest_name_digest_short_shape``
     - ``parse_name_digest()`` of :src:`rust/src/util/attest.rs`
     - Names of 0 to 4 ``n`` bytes and 63 to 65 zero digits
     - Requires a nonempty name and exactly 64 digest digits
   * - ``attest_name_missing_equals``
     - ``parse_name_digest()`` of :src:`rust/src/util/attest.rs`
     - Every byte string up to 6 bytes without ``=``
     - Refuses a missing separator
   * - ``attest_name_digest_all_shapes``
     - ``parse_name_digest()`` of :src:`rust/src/util/attest.rs`
     - Arbitrary inputs of every length from 64 to 70 bytes; a stub
       of ``decode()`` may write any 32 bytes, then succeed or fail
     - Calls the decoder only for a nonempty name and a 64-byte suffix,
       passing the exact slice; returns its bytes on success or
       ``-EINVAL`` on error
   * - ``attest_name_digest_eligible_equiv``
     - The shared Kani-only separator predicate and the parser's
       ``splitn`` shape
     - Every 64- to 70-byte input
     - The predicate is true exactly when the first ``=`` follows a
       nonempty name and leaves 64 suffix bytes; both cases are reachable
   * - ``attest_name_digest_verified_nibble``
     - The real ``parse_name_digest()`` and ``decode()``, with the
       separately verified ``nibble()`` contract
     - Every 64- to 70-byte input, including absent or misplaced
       ``=``; arbitrary digest bytes and output index
     - Accepts exactly a nonempty name followed by ``=`` and 64 valid
       hex digits, returns the original name slice and modeled digest
       byte, or refuses with ``-EINVAL``. Covers reach success, short
       input, empty name and invalid digest
   * - ``attest_name_digest_len_64``
     - ``parse_name_digest()`` and ``decode()`` of
       :src:`rust/src/util/attest.rs` and :src:`rust/src/util/hex.rs`
     - Every 64-byte input; proved nibble contract
     - Rejects because no nonempty name can leave 64 digest bytes
   * - ``attest_name_digest_len_65``
     - The same parser and decoder
     - Every 65-byte input; proved nibble contract
     - Rejects because a 64-byte suffix leaves an empty name
   * - ``attest_name_digest_len_66_reachable``
     - ``parse_name_digest()`` with an arbitrary decoder stub
     - The same first-``=`` assumption as the 66-byte real-decoder proof
     - An accepted all-zero digest, a decoder refusal and a bad first
       digit are reachable; the parser passes the exact suffix
   * - ``attest_name_digest_len_66``
     - The real ``parse_name_digest()`` and ``decode()``
     - First ``=`` after one name byte, then 64 arbitrary bytes;
       proved nibble contract
     - Decodes an arbitrary result position exactly or rejects an
       invalid digit with ``-EINVAL``
   * - ``attest_name_digest_len_67_reachable``
     - ``parse_name_digest()`` with an arbitrary decoder stub
     - The same first-``=`` assumption as the 67-byte real-decoder proof
     - An accepted all-zero digest, a decoder refusal and a bad first
       digit are reachable; the parser passes the exact suffix
   * - ``attest_name_digest_len_67``
     - The real ``parse_name_digest()`` and ``decode()``
     - First ``=`` after two name bytes, then 64 arbitrary bytes;
       proved nibble contract
     - The same exact result and error rule
   * - ``attest_name_digest_len_68_reachable``
     - ``parse_name_digest()`` with an arbitrary decoder stub
     - The same first-``=`` assumption as the 68-byte real-decoder proof
     - An accepted all-zero digest, a decoder refusal and a bad first
       digit are reachable; the parser passes the exact suffix
   * - ``attest_name_digest_len_68``
     - The real ``parse_name_digest()`` and ``decode()``
     - First ``=`` after three name bytes, then 64 arbitrary bytes;
       proved nibble contract
     - The same exact result and error rule
   * - ``attest_name_digest_len_69_reachable``
     - ``parse_name_digest()`` with an arbitrary decoder stub
     - The same first-``=`` assumption as the 69-byte real-decoder proof
     - An accepted all-zero digest, a decoder refusal and a bad first
       digit are reachable; the parser passes the exact suffix
   * - ``attest_name_digest_len_69``
     - The real ``parse_name_digest()`` and ``decode()``
     - First ``=`` after four name bytes, then 64 arbitrary bytes;
       proved nibble contract
     - The same exact result and error rule
   * - ``attest_name_digest_len_70_reachable``
     - ``parse_name_digest()`` with an arbitrary decoder stub
     - The same first-``=`` assumption as the 70-byte real-decoder proof
     - An accepted all-zero digest, a decoder refusal and a bad first
       digit are reachable; the parser passes the exact suffix
   * - ``attest_name_digest_len_70``
     - The real ``parse_name_digest()`` and ``decode()``
     - First ``=`` after five name bytes, then 64 arbitrary bytes;
       proved nibble contract
     - The same exact result and error rule
   * - ``attest_name_digest_name_255``
     - ``parse_name_digest()`` of :src:`rust/src/util/attest.rs`
       with an arbitrary decoder stub
     - A 255-byte name with eight arbitrary leading bytes, a fixed
       middle and 64 arbitrary digest bytes. The decoder stub may
       return any 32 bytes or fail after the parser checks the length
     - Accepts the full name only when the decoder succeeds. An early
       or leading ``=`` is refused
   * - ``attest_name_digest_name_256``
     - The same real parser with the arbitrary decoder stub
     - The same shape with a 256-byte name
     - Accepts the longest allowed name when decoding succeeds and
       rejects an early ``=`` or decoder failure
   * - ``attest_name_digest_name_257``
     - The same real parser with the arbitrary decoder stub
     - The same shape with a 257-byte name
     - Refuses an overlong name before decoding. A leading ``=``
       leaves no name; another early ``=`` leaves a wrong-length tail
   * - ``eventlog_records``
     - ``FileBuf::records()`` of :src:`rust/src/util/eventlog/mod.rs`
     - Every log of 0 to 32 bytes
     - Rejects a log containing a NUL without changing its bytes.
       Otherwise inserts a terminator just after the last newline,
       or at byte zero if there is no newline. The other bytes stay
       as they were, and the buffer stays one byte longer than the log
   * - ``tpm_ecdsa_signature_parse``
     - ``ecdsa_signature_parse()`` of :src:`rust/src/util/tpm_wire/parse.rs`
     - Every byte slice, including oversized ones. Both output
       coordinates start with arbitrary bytes
     - Accepts exactly a 72-byte ECDSA signature over SHA-256 with
       32-byte coordinates. Copies each coordinate it reads exactly
       and preserves the bytes of each unwritten coordinate

.. _kani-coverage-upatch:

Upatch uprobe records
~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-upatch>` :ref:`→ Lean 4 proof coverage <lean-coverage-upatch>`

.. list-table::
   :header-rows: 1
   :widths: 22 26 24 28

   * - Proof
     - Code
     - Inputs
     - Properties
   * - ``upatch_uprobe_record_one_contract``
     - ``uprobe_record_layout()`` of :src:`rust/src/util/upatch.rs`
     - A 218-byte buffer and one empty-path uprobe spec. The kind can
       be any of the four uprobe kinds. Path and build ID lengths are
       one; offset count is one or two. All other record bytes vary.
     - The result matches an independent model of the record rules:
       exact accepted fields and payload end, or ``-EINVAL`` on
       refusal. Covers reach a single probe with two offsets refused,
       a two-offset multi probe refused because its payload exceeds
       218 bytes, and a one-offset probe accepted. All unwind checks
       pass.
   * - ``upatch_uprobe_record_two_contract``
     - The same record helper
     - The same symbolic inputs in a 226-byte buffer
     - The same result rule. Covers reach a single probe with two
       offsets refused, a two-offset multi probe accepted, and a
       one-offset probe accepted with a 218-byte record end. The full
       table end check remains open. All unwind checks pass.

The contracts cover the allocation-free validation of one record.
They do not prove the surrounding program parser, allocations, sorted
input offsets, or that the full table ends at the metadata boundary.
The fully symbolic whole-table attempts at these lengths did not reach a
verifier result within the available memory and time budget.

These bounded checks do not prove file-system writes, TPM effects, or
arbitrary-length inputs. The I/O, key-path and pin-name slice helpers
are called by production code; their wrappers are exercised by unit and
functional tests. The two kept C pin-name proofs check
:src:`util/paths.h`, which no build includes. They do not prove the Rust
implementation.

The differences from the former C proofs are explicit:

* ``string_utf8`` checks lengths 0 through 5. This is enough for the
  function's width decision, which reads at most the first four bytes.
* ``string_search`` checks ``find()`` and ``contains()``. The C
  ``span_until`` and case-insensitive comparison contracts have no
  direct Rust function to check; their call sites use slice methods.
* The SHA-256 digest proof combines the verified digit contract with
  the real ``decode_pair()``, ``decode()`` and digest wrapper. For an
  arbitrary 72-byte buffer and lengths 0, 6, 7, 8, 70, 71 and 72, it
  proves ``-EINVAL`` for a wrong length or prefix. At length 71 with
  the correct prefix, 64 arbitrary digits succeed exactly when every
  digit is valid; invalid digits return ``-EINVAL``. On success an
  arbitrary output position matches the independent digit table model.
  The old C null-pointer case does not apply to a safe Rust slice.
  The old generic hex decoder's ``SIZE_MAX / 2`` length case is
  outside the Kani bound: a slice that large cannot fit the 6 GiB cap.
* The BPM OCI challenge has separate proofs for the Bearer scheme,
  one field, field assembly and wrapper calls. The scheme and general
  field proofs check every byte value up to 17 bytes. The tiny-field
  proof checks the same byte domain at 2/3/1 caps. The
  assembly proof
  admits any value subslice and strict remainder suffix, end or
  either field error. It checks the last value of each key and the
  exact returned slices. The wrapper proofs stub the scheme and field
  helpers. Each stubbed field step admits any key and value
  subslice, any strict remainder suffix, end or either field error.
  The wrapper proofs check that ``parse_challenge_with_caps()`` and
  ``parse_challenge()`` pass the exact slices and caps to every step
  and return the last value for each key. The joined proof covers a
  Bearer header up to 17 bytes at 2/3/1 caps. Its stub asserts that
  each field call lies within the tiny-field proof's length and caps
  domain. Longer headers and other caps remain open. The old C
  termination-in-buffer condition has no counterpart because
  Rust returns slices rather than copying into caller buffers.
* The attestation name/digest proof splits the separator cases from
  the decoder. For every 64- to 70-byte input,
  ``attest_name_digest_all_shapes`` calls the real parser with an
  arbitrary decoder stub. The stub can write any 32 bytes and then
  return success or any error. It records the input slice, so this
  proof checks that the parser calls the decoder only when the first
  ``=`` leaves a nonempty name and exactly 64 suffix bytes, passes
  that exact slice, and returns the bytes or ``-EINVAL``. The
  ``attest_name_digest_eligible_equiv`` proof checks the shared
  Kani-only predicate against the parser's split rule for every such
  input. The all-shapes proof checks that the real parser does not
  call the stub when this predicate is false. The
  ``attest_name_digest_len_64`` and
  ``attest_name_digest_len_65`` proofs run the real parser and decoder
  on every input at those lengths and check the refusal. At lengths
  66 to 70, the joined proofs place the first ``=`` at the only
  eligible position and leave all 64 digest bytes arbitrary. They
  check the exact name and an arbitrary output byte against the
  independent digit table, or ``-EINVAL`` for an invalid digit. Each
  has a companion proof with the same separator assumption and an
  arbitrary decoder stub. Its covers show that an accepted all-zero
  digest, a decoder refusal and a bad first digit are reachable. The
  verified nibble contract is a prerequisite for the real-decoder
  proofs. ``attest_name_digest_verified_nibble`` now runs the real
  parser and decoder together on every 64- to 70-byte input, including
  every first separator position. It checks acceptance, exact error,
  name slice and a symbolic digest byte. The earlier split proofs
  check the same cases independently.

  Three more proofs check 255-, 256- and 257-byte names with eight
  arbitrary leading bytes, a fixed middle and 64 arbitrary digest
  bytes. The old C proof checked 256 and 257; 255 is an extra
  boundary. Their decoder stub may return any 32 bytes or fail. A direct long-name
  proof with the real decoder exceeded the memory limit, so that
  machine-checked join remains open.
* ``io_append_text`` checks line syntax, and ``io_lines`` checks where
  to cut a torn tail. They do not prove the whole append transaction or
  its stat, write, sync and rollback failures. Those operations cross
  the OS boundary; the former C proof used stubbed syscalls. Rust unit
  tests exercise real files, including a short write and rollback.
* The number proofs cover the C proof's 22-byte bound, arbitrary
  limits, digit scanning, signed values, exact results and overflow.
  ``string_number_model`` remains the four-byte link to the Lean
  model. Rust returns a ``Result``, so a refusal has no output
  parameter to change.
* The attestation replay proof modeled records and the register state.
  The new parser proofs do not model TPM or event-log operations; the
  Lean replay model still requires a bridge to production Rust.
* The PCR value proofs split index selection from hex decoding to
  stay within Kani's 6 GiB limit. The real decoder checks every index
  with a fixed valid value and arbitrary non-NUL 64-byte fields at
  index zero, under a full-text C-string stub. A separate real C-string
  proof checks arbitrary 65-byte buffers without an early NUL. A real
  C-string proof also shows that any early NUL yields a short prefix;
  the real decoder refuses every short prefix under another scan stub.
  The mark and isolation proof checks every index with a decoder stub
  that can return either result and any output bytes. The full digest
  proof checks all 32 output bytes and independent case choices at
  index zero. The older bad-digit proof checks only ``g`` at each
  position; the arbitrary-byte proofs include other bytes and NUL.

  Open joins: no verified contract links the full-text scan stub to
  ``attest_pcr_cstr_full``, the short-prefix stub to
  ``attest_pcr_cstr_nul``, or the NUL and no-NUL split to one parser
  proof. The arbitrary-byte proofs always put a NUL at byte 64. No
  contract links the all-index decoder stub to ``hex_into()``. A
  single query combining every index with all arbitrary bytes and
  the real C-string scan has not completed.
* Pin path construction still has no full Kani harness. The pin path
  proofs cover slice construction, not allocation and file-system
  calls around it.

The Rust port uses slices and standard methods instead of the old C
span, prefix and token helpers, so those C-only memory contracts have
no direct production function to prove. The corresponding behavior
still needs review at its Rust call sites. Claims above apply only to
inputs and functions each row names.

CBMC proofs
-----------

Every CBMC proof shows that the code reads and writes nothing outside its
objects and has no undefined arithmetic for the inputs it covers, besides
the properties the tables list. "Every input" means every input of any
length. A bound such as "up to 22 bytes" means every input of that length
or shorter, and "lengths 0 to 6" every input of each of those lengths.

.. _cbmc-coverage-strings:

Strings, hex, paths, and file I/O
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-strings>` :ref:`→ Kani proof coverage <kani-coverage-strings>` :ref:`→ Lean 4 proof coverage <lean-coverage-strings>`

.. list-table::
   :header-rows: 1
   :widths: 22 26 18 34

   * - Proof
     - Code
     - Inputs
     - Properties
   * - ``paths-bpffs-name``
     - ``upatch_bpffs_name()``, ``upatch_name_from_bpffs()``
     - Names up to 4 bytes, pin names up to 8
     - A name without ``~`` maps to a pin name without a dot and back to
       itself; a pin name without a dot that decodes is the encoding of
       what it decodes to
   * - ``paths-bpffs-name-model``
     - ``upatch_bpffs_name()``, ``upatch_name_from_bpffs()``
     - Up to 8 bytes, buffers up to 18
     - The result and the string of the Lean model ``Shirudo.PinName``

.. _lean-proof-coverage:

Lean 4 proofs
-------------

Each proof holds for every input of the model; the last column says how
the model follows production code.

.. _lean-coverage-strings:

Strings, hex, paths, and file I/O
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-strings>` :ref:`→ Kani proof coverage <kani-coverage-strings>` :ref:`→ CBMC proof coverage <cbmc-coverage-strings>`

.. list-table::
   :header-rows: 1
   :widths: 22 30 26 22

   * - Model
     - Theorems
     - Assumptions
     - Follows the code
   * - ``Shirudo.Number``, ``parse_u64()`` and ``parse_x64()`` of
       :src:`rust/src/text.rs`
     - ``parse_exact``: for digit strings of every length, the value they
       spell, or ``-ERANGE`` exactly when it passes ``max``
     - ``max`` fits a ``__u64``
     - Kani comparison ``string_number_model`` covers inputs up to
       4 bytes
   * - ``Shirudo.PinName``, ``upatch_bpffs_name()`` and
       ``upatch_name_from_bpffs()`` of :src:`util/paths.h`
     - ``decode_encode``: a name without ``~`` decodes back from its
       encoding; ``dot_not_mem_encode``: an encoding holds no dot;
       ``encode_injective``: no two names without ``~`` share a pin;
       ``encode_decode``, ``tilde_not_mem_decode``: a pin name without a
       dot that decodes is the encoding of a name without ``~``;
       ``bpffsName_ok``, ``nameFromBpffs_ok``, ``pin_round_trip``: the
       same through the buffers, ``-ENAMETOOLONG`` exactly where the C
       refuses
     - A C string is shorter than 2^63 bytes
     - Kani ``pin_name_encode``, ``pin_name_decode`` and
       ``pin_name_roundtrip`` compare the Rust slice helpers within
       their stated bounds. CBMC ``paths-bpffs-name-model`` still
       checks :src:`util/paths.h`, which no build includes.
   * - ``Shirudo.Hex``, :src:`rust/src/util/hex.rs`
     - ``decode_encode``, ``length_encode``, ``encode_lower``: an encoding
       is lowercase hex twice its length that decodes back;
       ``decode_spec``: ``decode()`` takes exactly ``2 * n`` hex
       digits of either case, and its bytes encode back to them in
       lowercase; ``decodeMax_spec``: ``decode_max()`` takes exactly
       the even runs of at most ``2 * cap``; ``encode_injective``
     - A string is shorter than ``SIZE_MAX``
     - Kani comparisons ``hex_roundtrip``, ``hex_decode``,
       ``hex_decode_max`` and ``hex_encode_model`` cover their
       stated bounds; the C model went with ``util/hex.c``

.. _lean-coverage-json:

JSON
~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-json>`

.. list-table::
   :header-rows: 1
   :widths: 22 30 26 22

   * - Model
     - Theorems
     - Assumptions
     - Follows the code
   * - ``Shirudo.JsonString``, the strict ``put_string()`` that
       ``json_str()`` calls and ``Cursor::string()`` of
       :src:`rust/src/util/json/`
     - ``read_write``: the reader returns exactly every string the writer
       takes and stops at its closing quote; ``write_isSome``: the writer
       takes exactly well-formed UTF-8 without NUL; ``write_string``: it
       writes one ECMA-404 string in well-formed UTF-8, with no control
       byte and no ``"`` or ``\`` outside an escape; ``readString_wf``:
       whatever the reader returns, from any input, is well-formed UTF-8
       without NUL
     - The emitter has room; for ``read_write``, the string fits
       ``JSON_MAX_STRING_BYTES`` and the buffer; well-formed UTF-8 is
       Table 3-7, which the Rust core checks
     - Kani compares the strict writer with a byte model of Lean's
       ``writeBody`` through
       four input bytes, checks the reader and writer round trip through
       four bytes, and checks the UTF-8 width rule. The six-byte reader
       model and the full string grammar remain unproved in Rust

.. _lean-coverage-packages:

Packages, archives, and Beefiles
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-packages>` :ref:`→ Kani proof coverage <kani-coverage-packages>`

.. list-table::
   :header-rows: 1
   :widths: 22 30 26 22

   * - Model
     - Theorems
     - Assumptions
     - Follows the code
   * - ``Shirudo.SemVer``, ``semver::compare()`` of
       :src:`rust/src/util/bpm_package/`
     - ``compareStrings_refl``, ``compareStrings_swap``,
       ``compareStrings_trans``: a total order on strings of every
       length; ``compareStrings_eq_iff``, ``compareStrings_invalid``,
       ``compareStrings_valid``: equal exactly for the same version up to
       build metadata, and for strings that are not SemVer for the same
       bytes; ``numCmp_value`` and the other rules of SemVer 2.0.0
       precedence
     - None; numeric identifiers compare by value only without a leading
       zero, which ``semverParse_wellFormed`` shows the parser ensures
     - None since the port to Rust; the CBMC model went with
       ``util/bpm_package.c``
   * - ``Shirudo.ArchivePath``, ``archive_rel_ok()``,
       ``package_member_name_ok()`` and the member checks of
       ``extract()`` of :src:`rust/src/util/bpm_package/`
     - ``relOk_iff``, ``relOk_plain``: the check takes exactly the relative
       paths of plain components, with or without a final ``/``;
       ``relOk_contained``: every name it takes, resolved below any
       directory, leads strictly below it, as does each directory on the
       way; ``memberNameOk_iff``: a member matches only as one plain
       component, ``/`` and the member; ``extract_contained``: every
       member extracted is a regular file or a directory strictly below
       ``dest``, or ``dest`` itself
     - Resolution as the kernel walks a path, ``.`` staying, ``..`` going
       up and an empty component refused; the extraction's limits on
       count, size and path length are left out
     - Kani compares ``archive_rel_ok()`` with a byte-position model
       for names of 0 to 10 bytes and checks the member suffix rule
       for names of 0 to 10 bytes and members of 0 to 3 bytes. A direct
       Kani proof checks that ``package_member_name_ok()`` composes
       both rules and ``archive_rel_ok(member)`` at those bounds.
       Extraction containment still rests on review; the CBMC model
       of the two checks went with ``util/bpm_package.c`` in the port
       to Rust

.. _lean-coverage-package-tree:

Package tree
~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-package-tree>` :ref:`→ Kani proof coverage <kani-coverage-package-tree>`

.. list-table::
   :header-rows: 1
   :widths: 22 30 26 22

   * - Model
     - Theorems
     - Assumptions
     - Follows the code
   * - ``Shirudo.TreeSync``, ``sync()`` and ``recover_pending()`` of
       :src:`rust/src/builtin/bpm/tree.rs`
     - ``generation_mono``, ``lastSeq_mono``, ``log_grows``: between any two
       points of any history of syncs of signed publications, stops after
       any write and reboots, the generation, the cursor and the tree
       eventlog never go back; ``manifest_fixed``: at an equal generation
       only the recorded manifest; ``older_refused``,
       ``accepted_older_refused``: a publication older than one accepted
       writes nothing; ``log_increasing``, ``measured_increasing``: each
       operation applied at most once, in increasing order, in the tree
       eventlog and in this boot's records; ``recover_pending``,
       ``measured_kept``, ``recover_settles``: after a stop between
       ``pending.json`` and the commit, recovery appends the operation once,
       exactly when it was measured or appended, and otherwise leaves the
       cursor below it; nothing measured is lost; ``state_is_fold``,
       ``replay_not_bad``: the state is the fold of the tree eventlog but
       between an append and its commit; ``applied_signed``,
       ``applied_consistent``: an applied operation is one of a signed
       publication of the tree, and that of every one when the signer never
       gives a number two operations; ``outcomes_cover``,
       ``outcomes_fixed``, ``lastSeq_le_head``: the outcomes record has a
       line for every operation from 1 to the cursor, in order, no line
       at or below the cursor ever changes, and the cursor never passes
       the head of the recorded publication. All of these hold across
       segment boundaries, as a publication of any base is a sync;
       ``walk_same_ops``: the segments of a walk, each recorded before
       its operations, apply the operations of the tree taken as one
       publication, in its order, with the same ``pending.json``,
       register, tree eventlog and outcomes writes, and end at the same
       cursor and projection root
     - A sync that walks is one sync per segment: it leaves out only the
       state each segment but the last writes at its end, which the next
       segment's record overwrites with the same cursor and root, and
       its cut keeps every line; the base and prefix checks are left out
       of the model, as they only refuse more. A manifest digest names
       one publication; the hash is injective on
       (root, digest) and never 64 zeros; only sync writes the tree files,
       each write whole, one sync at a time; the unlink of ``pending.json``
       succeeds; an extend and its eventlog record are one write
     - The bounded ``bpm_tree_publication_follows``,
       ``bpm_tree_segment_precedes`` and ``bpm_tree_walk_within`` proofs
       check the publication and segment decisions. The connection to
       the sync and recovery model, including ``TreePublication::parse()``,
       is by review
   * - ``Shirudo.TreeOverlap``, :src:`rust/src/util/bpm_tree_overlap.rs`
       against ``selector_matches()`` of
       :src:`rust/src/util/bpm_tree_state.rs`
     - ``disjoint_sound``: no node matches two selectors that
       ``selectors_disjoint()`` calls disjoint; ``covers_sound``: a
       selector that ``selector_covers()`` says covers another matches
       every node the other matches; ``addLive_false``: an add that
       ``add_live()`` says is no longer live is followed by a delete of
       the same upatch that matches every node the add matches;
       ``prefixes_meet_iff``: two release prefixes take a common release
       exactly when one takes the other read as a release;
       ``disjoint_comm``, ``covers_refl``: the order of two selectors
       does not matter, and a selector covers itself
     - One node for both selectors: its release, machine, build ID,
       config values and labels are the same for the two matches, and
       ``/proc/config.gz`` and ``/boot/config-<release>`` give an option
       the same value; a match that returns an error is no answer
     - Review; the CBMC harnesses of the publisher's checks and the
       node's match went with ``util/bpm_tree_overlap.c`` and
       ``util/bpm_tree_state.c`` in the port to Rust

.. _lean-coverage-attestation:

Attestation, event logs, and TPM
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-attestation>` :ref:`→ Kani proof coverage <kani-coverage-attestation>`

.. list-table::
   :header-rows: 1
   :widths: 22 30 26 22

   * - Model
     - Theorems
     - Assumptions
     - Follows the code
   * - ``Shirudo.Chain``, the register of :src:`rust/src/util/chain.rs`
     - ``register_injective``, ``register_tagged_injective``: equal
       registers come from the same events, tagged the same, in the same
       order; ``register_injective_on``: the same with the hash injective
       only on the pairs the two sequences fold; ``register_eq_foldl``: the
       register folds the events in the order they came;
       ``history_ignores_outcomes``: a upatch tree's history root is the
       same on two nodes that processed operations of the same digests,
       whatever outcome each had; ``processAll_history``,
       ``historyRoot_append_one``: it takes one step per operation
     - The hash is injective on the (register, event) pairs (for
       ``register_injective_on`` only those folded) and never yields the
       initial value; ``register_tagged_injective`` also takes the tagged
       encoding as injective, which ``Shirudo.Events`` proves
     - Review
   * - ``Shirudo.Events``, the event encodings of
       :src:`rust/src/util/chain.rs`
     - ``bytes_injective``: two admitted events hash the same bytes only
       when they are the same event; ``listing_injective``: the init
       event's listing spells one set while no name holds a newline;
       ``sorts_unique``: ``qsort()`` leaves a set of distinct names in one
       order; ``replay_injective_on``, ``replay_collision``,
       ``verify_sound``: equal registers come from the same typed events in
       the same order, or the strings hashed hold a SHA-256 collision or a
       string that hashes to zero; ``upatch_cut``, ``listing_newline``,
       ``sorts_tie``: where the domain ends
     - SHA-256 maps no two different strings the two histories hash to one
       digest and none to 32 zero bytes; names ``upatch_name_valid()``
       accepts of at most 256 bytes; sequence numbers of a ``__s64``
     - Review of the listing of a non-empty set and the NV extend; the
       CBMC harness of the rest, ``chain-events``, went with
       ``util/chain.c`` in the port to Rust
   * - ``Shirudo.Measured``, ``measured_event()`` of
       :src:`rust/src/util/measured.rs`
     - ``holds_iff``: ``measured_holds()`` finds a name and payload exactly
       when the last init, load or unload bearing on the name is its load
       with that payload; ``measuredSet_nodup``: each name once;
       ``measuredSet_init``: an init record starts the set over;
       ``holds_last_load``, ``not_holds_after_unload``
     - None
     - Review
   * - ``Shirudo.EventlogRecord``, ``walk_lines()`` of
       :src:`rust/src/util/eventlog/mod.rs` and ``upatches_line()`` of
       :src:`rust/src/util/eventlog/records.rs` on the records
       :src:`rust/src/builtin/upatch/ops.rs`,
       :src:`rust/src/builtin/init/restore.rs`,
       :src:`rust/src/builtin/keys.rs` and
       :src:`rust/src/builtin/bpm/tree.rs` write
     - ``read_upatch``, ``read_init``, ``read_key``, ``read_tree``: every
       record the writers give reads back as exactly the events
       ``Shirudo.Measured`` folds, whatever its other fields hold;
       ``load_from_fields``, ``unload_from_fields``, ``init_from_type``:
       from any line, a load or an unload comes only from that line's
       ``type`` and ``upatch`` member, or from an entry of an init
       record's ``set`` that names both its fields, each with a name and
       a payload ``upatch_member_valid()`` accepts, and an init event only
       from a ``type`` of ``init``
     - ``parse_schema()`` hands over the members as the line holds them,
       its strings as ``Shirudo.JsonString`` proves them read; names
       ``upatch_name_valid()`` accepts and 64 hex digits from the
       writers; the limits on a key's, a string's and a line's length,
       on depth and on the number of keys, which only refuse more, are
       left out
     - Review; the ``eventlog`` unit suite reads a line whose set entry
       names no upatch
   * - ``Shirudo.AttestReplay``, ``on_record()``, ``check_epoch()``,
       ``check_replay()`` and the expected init check of
       ``check_state()`` of :src:`rust/src/util/attest.rs`
     - ``select_sound``: when every check passes, the certified register
       value is the fold of the last init record and the records after
       it, that init carries the expected digest and the certified reset
       count, and every record after it names an event whose digest is
       its own; ``verify_history``: whatever extended the register, it
       was extended by the expected init event and then by exactly the
       events those records name, in order, or SHA-256 collides on the
       strings of the two folds; ``passes_witness``: the checks can pass
     - The register value and its certification as ``read_register()``,
       ``check_signed()`` and ``check_certify()`` check them; the expected init event, which
       ``attest verify`` computes when given ``--cert``; SHA-256 as
       ``Shirudo.Events`` takes it for ``verify_history``
     - Review; the bounded CBMC bridge went with the C implementation in
       the port to Rust

.. _lean-coverage-config:

Config activation and system inputs
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-config>`

.. list-table::
   :header-rows: 1
   :widths: 22 30 26 22

   * - Model
     - Theorems
     - Assumptions
     - Follows the code
   * - ``Shirudo.ConfigActivation``, the config activation of
       :src:`rust/src/util/config_update.rs` as ``image update``,
       ``status`` and ``init`` drive it
     - ``consistent_or_refusing``, ``refusal_persists``: the PCR replays
       from the record with its config mounted, or every command but
       ``status`` and ``image status`` refuses, a pending or drifted state
       until the TPM boot changes; ``extends_once``,
       ``extension_follows_pending``, ``interrupted_never_extends``: one
       extension per activation and TPM boot, after the pending record,
       none after an interruption; ``reboot_stale``, ``reboot_recovers``,
       ``boot_completion``: after a reboot commands refuse until ``init``
       records a boot event, which an uninterrupted ``init`` does, and from
       any journal ``init`` completes only with the PCR holding exactly the
       selected config's boot event; ``configInUse_vouched``,
       ``mounted_selected``, ``consistent_mounted``, ``journal_wellformed``,
       ``pcr_replay``, ``completion_by_complete``
     - Commands one at a time; an atomic ``state`` rename; a crash leaves a
       prefix of a line; only shirudo writes the journal and the config
       mount during a boot; PCRs reset only at a reboot or TPM Restart;
       equal values from equal extensions (``pcr_value_eq_iff`` with
       ``Shirudo.Chain``'s assumptions); TPM boot identities never repeat;
       a TPM Restart or Resume only between commands
     - Review; the CBMC harness ``config-update-follows`` of
       ``event_follows()`` and ``same_event()`` went with
       ``util/config_update.c`` in the port to Rust

.. _lean-coverage-upatch:

Upatch format, metadata, and writers
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. rst-class:: section-link

:ref:`→ specifications <specifications-upatch>`

.. list-table::
   :header-rows: 1
   :widths: 22 30 26 22

   * - Model
     - Theorems
     - Assumptions
     - Follows the code
   * - ``Shirudo.UpatchLoad``, the load, unload and purge of
       :src:`rust/src/builtin/upatch/ops.rs`, the gate of :src:`rust/src/util/image_runtime.rs` and
       the boot restore of :src:`rust/src/builtin/init/restore.rs`
     - ``undo_pass_sound``: once a command's undo pass is done, every pin
       directory holds one link, of the payload its xattr names and this
       boot's records hold, and every archive file shirudo wrote is on
       record; ``loaded_once``: no name holds two links;
       ``recorded_runs``: every name the records hold is pinned with one
       link of that payload; ``commands_need_init``: every command runs
       in a boot whose init record is on the log;
       ``init_restores_exactly``: ``init`` loads exactly the labeled
       archive files whose last record is a load of that payload, and the
       new boot's records hold exactly those; ``log_sublist_register``,
       ``register_length``, ``register_eq_log_iff``, ``replay_differs``:
       this boot's records are a sublist of the register's events, equal
       once the lock is free unless an append was lost, and a difference
       shows in the replay; dropping the lock, the undo pass, its refusal,
       the gate, the undo of a failed payload xattr, the lock across the
       purge or the restore's filter breaks the matching theorem
     - The lock excludes and a kill releases it; a kill keeps pins and
       files; pin directory removals, archive renames and appends are
       whole; a reboot clears pins and register and ``init`` runs as one
       step; root changes only unlabeled archive files and brings files
       back; the hash of ``Shirudo.Chain`` for ``replay_differs``
     - Review; the CBMC harness ``measured-fold-model`` of
       ``measured_event()`` and ``measured_holds()`` went with
       ``util/measured.c`` in the port to Rust

Not covered yet
---------------

The fuzz targets in :doc:`test-coverage` cover these parsers. Proofs
still do not cover the JSON reader and writer beyond the bounds above,
the OCI
client of :src:`rust/src/util/bpm_oci/` beyond the bounded name
checks above, the package reader of
:src:`rust/src/util/bpm_package/` beyond the bounded TAR fields,
checksum rejection and relative paths above, including full header
checksum comparison, member matching, version order and upatch member
names, the TPM structures beyond the signer and signature checks above,
policy digests and key derivations of :src:`rust/src/util/tpm_wire/`,
the eventlog's JSON record parsing of
:src:`rust/src/util/eventlog/`, the site configuration
of :src:`rust/src/util/config.rs`, the kernel's build ID of
:src:`rust/src/util/kernel_build_id.rs`, the registry source and tree
lines of :src:`rust/src/util/bpm_source_config.rs`, the bootstrap file
of :src:`rust/src/util/image_bootstrap.rs`, reading the config image's
superblock in :src:`rust/src/util/config_image.rs`, the ``.upatch`` container
reader of :src:`rust/src/util/upatch.rs` and its ``.rodata`` reader of
:src:`rust/src/util/upatch_rodata.rs`, the package-tree publication
reader and writer of :src:`rust/src/util/bpm_tree.rs`, the package-tree
manifest of :src:`rust/src/util/bpm_package/publication.rs`, and
package-tree sync in :src:`rust/src/builtin/bpm/tree.rs`. Proofs also
leave open how ``parse_schema()`` dispatches objects, arrays and maps to
their schemas,
the OTLP headers a configuration adds, the registry references and URLs,
the kernel configuration the tree selectors read, the tree log, the
evidence document beyond its PCRs, the config update record, the site
configuration file and the config image's settings and tree.

The trusted-set loaders in :src:`rust/src/util/keys.rs` also have no
proof: ``load_set()``, ``load_image_at()`` and ``load_image_root()``
select certificates from a keys directory or config image;
``scan_trusted()``, ``scan_trusted_at()`` and ``admit_vouched()``
collect and admit the vouched certificates; ``TrustedSet::holds()``
and ``TrustedSet::add()`` check and change membership; and
``TrustedSet::digest()`` and ``anchor_digest()`` form the set's
digest. Unit tests cover examples, but no Kani proof checks these
rules over a bounded range. Nor is there a proof of ``read_root()``
in :src:`rust/src/util/config_image.rs`, which reads the 64 lowercase
hex digits of a config image's root file.

Open R28 gaps
-------------

These are contracts that the current Rust proofs have not yet established.
Remove an item only when a verified proof covers the named behavior, or a
reviewed Rust type or library guarantee makes the former C condition
inapplicable. R28 also requires a Rust replacement for every remaining C
harness in :src:`testing/proofs/cbmc/proofs.list`; that migration is open.

Strings, hex, paths, and file I/O
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

* Character search: the old ``span_until`` and case-insensitive
  search behavior at Rust call sites, and the former C span, prefix and
  token memory contracts.
* Generic hex parsing: the decoder's oversized-length boundary
  cannot be represented by a slice within the Kani memory limit.
* I/O and paths: the full append transaction with stat, write, sync and
  rollback failures; pin path allocation and file operations; and the
  two kept C bpffs-name proofs, which still target an unused C header.

Packages, archives, and Beefiles
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

* BPM TAR: the helper is checked for a symbolic 64-byte slice at each
  of the eight offsets production passes (0, 64, 128, 192, 256, 320,
  384, 448), plus the old C proof offset 116. These are helper results,
  not whole-header guarantees. The eight-byte field is also proved
  separately with the rest of the header zero. A symbolic field and
  symbolic window together, and aggregation of arbitrary bytes across
  the whole 512-byte header, remain open. The direct combined proof
  exceeded the 6 GiB Kani limit.
* BPM SemVer: full version validity and prerelease extraction are
  proved by composing the core and identifier models at the old
  11-byte bound. A direct whole-parser proof exhausted the 6 GiB
  limit. Versions longer than 11 bytes, including numeric overflow,
  are not formally proved; unit tests exercise overflow in each
  numeric field.
* BPM Beefile arrays and tables: the element step is proved for every
  zero- to ten-byte input, split by literal quote, basic quote and
  other prefixes. The two quoted proofs compose with the existing
  twelve-byte string proofs. The count loop is proved with two abstract
  step results and limits 0 to 2, using marker input like ``[aa]``
  and ``[a!]`` rather than the real element step inside the loop.
  The framing loop is proved for every byte string of up to ten
  bytes and limits 1 or 2 against an independent cursor model, with
  each abstract element represented by ``a``. It checks brackets,
  blanks, count and trailing bytes without decoding quoted elements.
  The complete ``parse_string_array()`` join with real elements remains
  unproved. The fixed ``["a"]`` case proves that only blanks
  may follow its closing bracket for tails of 0 to 3 bytes. Longer
  arrays and the old 1023- to 1025-byte element boundary remain
  unproved. The three stray table headers are proved on an empty spec.
  The slot rule is proved for all counts through each limit, and a unit
  test exercises all four real tables through their limits. The old C
  table harness also ran the
  whole Beefile parser with a symbolic count, checking its return code
  and count after one more table. The Rust slot proof and unit test do
  not yet prove that header dispatch and count change together. The
  four package-owned names and their ``/a`` children are proved to be
  refused without changing the target list; longer descendants remain
  outside that proof.
  ``-ENAMETOOLONG`` is unreachable in the ten-byte element proofs,
  so the unit tests check length-before-limit error order. A direct
  1023-byte Kani run exhausted 6 GiB; unit tests check all three long
  lengths and error order.
* BPM Beefile versions: the old 5- to 9-byte implication is proved.
  The builder's 127-byte version limit and longer versions remain
  outside that proof.
* BPM Beefile fixes: the ID grammar is proved for zero to two bytes,
  but the parser's duplicate rejection and ascending order for three
  IDs at that bound remain unproved.
* BPM Beefile members: ``bpm_beefile_member_join`` proves the builder's
  exact output, and ``bpm_beefile_member_path`` proves the joined bytes
  satisfy the independent relative-path rule. Its valid-input assumptions
  match the ``bpm_beefile_target_path`` and ``bpm_archive_relative``
  proofs. ``bpm_archive_relative`` establishes that the rule equals
  ``archive_rel_ok()`` for every byte string up to ten bytes, covering the
  three- to nine-byte join. ``bpm_package_member_parts`` proves the
  first-slash and suffix comparison for names of 0 to 10 bytes and
  members of 0 to 3 bytes. Stubbed wrapper proofs check that
  ``package_member_name_ok()`` returns false for no member, or passes
  the exact name and member to ``archive_rel_ok(name)``, the member
  comparison and ``archive_rel_ok(member)`` in that order, returning
  their conjunction. The wrapper proof uses short symbolic slices
  because those helpers are stubbed. A direct proof also compares
  the real ``package_member_name_ok()`` against the independent rules
  for all names of 0 to 10 bytes and members of 0 to 3 bytes.
  Acceptance and each refusal path are reachable. The full Beefile
  parser rejects NUL before these helpers run; the helper proofs do
  not establish that a tar member name can contain NUL. Longer paths, the
  ``entry_name()`` ``-ENAMETOOLONG`` branch (unreachable at this bound),
  the old "refused exactly when it does not fit" contract, and the complete
  archive-building flow remain unproved.

Registry, index, and package state
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

* BPM OCI challenge: the scheme-to-wrapper join holds for a
  17-byte Bearer header and tiny 2/3/1 caps. Each call of its modeled
  field step is within the separately proved real field-step domain,
  as the coverage row above explains. Longer headers, field semantics
  at other caps, and a single whole-parser proof with the real field
  step remain open.

Attestation, event logs, and TPM
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

* Attestation: machine-check the direct 255- to 257-byte name and
  real-decoder join, a single full-index/full-value PCR query, and the
  event-log replay rule tied to the Rust implementation. The 64- to
  70-byte parser and decoder are checked together above.

Upatch metadata
~~~~~~~~~~~~~~~

* The one-program ``Specs::parse`` table join remains unproved at the
  218- and 226-byte uprobe record lengths. With the record helper
  verified and stubbed, the fully symbolic 218-byte run reached its
  3600-second limit at about 13.6 GB of observed RSS; loop unwinding
  at bound 16 was unresolved. The earlier 226-byte full-parser run
  exhausted the 14 GiB verifier limit. A fully symbolic
  ``attach_spec`` contract also exhausted that limit during solver
  reduction. None of these runs establishes a table property. The
  passing record contracts above cover only the layout check.
