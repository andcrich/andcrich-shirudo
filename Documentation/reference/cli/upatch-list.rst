..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo upatch list
===================

List the upatches archived on this host next to the ones loaded now, and
flag drift between the two.

Runs on: target, as root with the runtime binary. On a host without
shirudo state it lists no upatch. Requires: nothing. Changes measured
state: no.

Usage
-----

.. code-block:: none

   shirudo upatch list [--json]

Description
-----------

``list`` reads the archive ``/var/lib/shirudo/upatches/*.upatch``, which
``init`` restores at boot, and the pin directories under
``/run/shirudo/bpffs/upatches/``, and prints ``upatches (<n>):`` with a
row for each archived artifact and each pinned upatch without one:

- ``NAME``.
- ``LOADED``: ``yes``, ``no`` or ``?``. A BPF upatch is loaded while it
  has a pin directory, as ``status`` lists it, whatever programs it
  attaches: a upatch of serializers and maps alone is loaded too. A
  Node.js artifact is installed when its signed payload is archived.
  A Java
  upatch is loaded while its installed jar is the archived one.
- ``ARCHIVED``: ``yes``, or ``no`` for a upatch loaded without an
  archive copy, which is gone at the next boot.
- ``TYPE``: ``load`` or ``unload``.
- ``KIND``: the payload kind, ``bpf`` or ``java``.
- ``PAYLOAD``: the first 16 hexadecimal characters of the payload
  digest, from the archive or, for a upatch without one, from its pin.

A value that cannot be read is ``?``. An archived artifact that cannot
be read keeps the name of its file, ``upatch list: cannot read <path>:
<error>`` says why, and the other columns are ``?``. An archived upatch
whose pin directory cannot be read, for a reason other than its absence,
has ``LOADED`` ``?``, and ``list`` reports ``upatch list: cannot read
the pins of <name>`` with the error. Either way, ``list`` lists the
other upatches and exits 1.
The ``NAME`` column is as wide as the longest name it holds, and 24
characters at least.

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 18 12 12 58

   * - Option
     - Argument
     - Default
     - Description
   * - ``--json``
     - none
     - off
     - Print one JSON document: ``schema`` (1) and ``upatches``, one
       object per row with ``name``, ``loaded``, ``archived``, ``type``,
       ``payload_type``, ``payload_sha256`` and ``error``. A value that
       cannot be read is ``null``; ``error`` is ``null`` unless the
       archived artifact cannot be read, and then says why.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - The list was printed.
   * - 1
     - An archived artifact or the pin directory of an archived upatch
       could not be read: the list was printed, with ``?`` for what
       could not be read. Or the JSON document could not be built.
   * - 2
     - A usage error: an unknown option, ``--json`` given twice, or an
       argument.

Examples
--------

List the upatches of a target with one loaded upatch:

.. code-block:: console

   target# shirudo upatch list
   upatches (1):
     NAME                      LOADED  ARCHIVED  TYPE    KIND  PAYLOAD
     shirudo-test-basic        yes     yes       load    bpf   8aee7072a1a15e4d..

The same target after the unload:

.. code-block:: console

   target# shirudo upatch list
   upatches (0):
     none

Related
-------

- :doc:`upatch-get`
- :doc:`upatch-load`
- :doc:`status`
- :doc:`/reference/json-output`
