..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo upatch node-attach
==========================

Apply a measured Node.js upatch to a selected running process.

Runs on a target with ``node.runtime = true`` in its authenticated
configuration. The upatch must already be loaded.

Usage
-----

.. code-block:: none

   shirudo upatch node-attach <name> (--pid <pid> | --cgroup <path>)
                             [--shared-netns] [--remove]

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 20 15 15 50

   * - Option
     - Argument
     - Default
     - Description
   * - ``--pid``
     - Process ID
     - None
     - Select the process ID as seen by Shirudo.
   * - ``--cgroup``
     - Cgroup path
     - None
     - Select the processes directly in an absolute cgroup v2 path,
       relative to the root of the cgroup hierarchy. The root cgroup
       and child cgroups are excluded.
   * - ``--shared-netns``
     - None
     - Off
     - Permit a process in Shirudo's network namespace. Use this only
       when the processes sharing that namespace can be trusted with
       access to each other's Inspector.
   * - ``--remove``
     - None
     - Off
     - Call the module's removal function before unloading its artifact.

Description
-----------

The command verifies the installed artifact against the register and the
enrolled keyring. It selects a Node.js process launched with a script,
with no options before that script except a fixed loopback ``--inspect-port``.
The process can set ``NODE_OPTIONS`` to Shirudo's startup preload
``--require=/run/shirudo-node/startup.cjs`` or leave it empty. The command
enters the process's network namespace and signals it to open the Inspector on
its default loopback port ``9229`` or a port configured at launch with
``--inspect-port=127.0.0.1:<port>``. An occupied port prevents the signal.
Shirudo requires a known port. Node.js also accepts port ``0`` to choose
a free port at activation time.
Before a request, Shirudo checks that the peer socket belongs to the
selected process. It evaluates the signed module, closes the connection
and checks that the listener closed.

The command applies the mode in ``node.mode`` to the main JavaScript
isolate. Run it again after changing the authenticated mode. A cgroup
pass contacts eligible processes in sequence and reports each result.
It skips processes that exit or leave the selected cgroup before
activation. Processes created after the pass need startup activation
or another pass.

A busy port, unsupported launch form or unverified shutdown is reported
as a failure. The command keeps an existing Inspector open. In a shared
namespace, separate Inspector ports resolve collisions but any local
process that can reach the listener can use it during activation.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - The operation completed. A module can report ``not_applicable``.
   * - 1
     - The artifact, process or Inspector could not be verified, or
       activation or shutdown failed.
   * - 2
     - Invalid command usage.
