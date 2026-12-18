..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators, upatch authors

Activate a Node.js upatch at startup
===================================

A Node.js upatch is a signed CommonJS module. It runs in each Node.js
process that preloads the Shirudo startup script. A patch can hook a
vulnerable operation and report or block matching calls while leaving
benign calls to the original implementation. The tested Node.js major lines\nare 22, 24 and 26.

Configure the target
--------------------

#. Set ``node.startup = true`` and ``node.mode = report`` in the target's
   authenticated configuration. Activate the configuration image and
   run ``shirudo upatch reconcile``.
#. Subscribe the target to a tree containing the Node.js upatch, or
   install the signed artifact with ``shirudo upatch load``. The target
   verifies the signature against the enrolled keyring, archives the
   artifact, records its digest in the TPM register and publishes the
   module to ``/run/shirudo-node``.
#. Opt in the service through its launch environment. Add
   ``--require=/run/shirudo-node/startup.cjs`` to its ``NODE_OPTIONS``.
   For a systemd service, order it after ``shirudo.service``. For a
   container, mount the whole directory read-only inside the container
   at the same path. Mount the directory so atomic file replacements
   on the target remain visible to later starts.
#. Start or restart the selected workload. Look for an ``applied``,
   ``not_applicable`` or ``failed`` record from ``shirudo-node`` in its
   standard error. The record identifies the upatch, process, thread
   and mode. An installed upatch in ``shirudo status`` records package
   state. Check the workload records for coverage.

Move to enforcement
-------------------

After checking report-mode matches and benign traffic, set
``node.mode = enforce`` in the authenticated configuration, activate it
and run ``shirudo upatch reconcile``. Start new workload instances or
restart existing ones to read the new mode. Set ``node.startup = false``
to turn off startup activation, or apply the upatch's signed unload
directive to remove it from later starts. Processes already running
keep the hooks they installed until they exit.

The startup path runs before the application entry point. A workload
that clears ``NODE_OPTIONS``, uses a separate mount namespace without
the startup directory, or starts before that directory is available
needs its launch configuration corrected. The preload records module
failures and lets the application continue. Check the workload's logs
before relying on enforcing mode.

Attach to a running process
---------------------------

Set ``node.runtime = true`` in the authenticated configuration and load
the signed upatch. Run ``shirudo upatch node-attach`` with its name and a
host PID or a workload's cgroup v2 path. The process may have started
before Shirudo loaded the upatch. With a cgroup, the command discovers
the eligible processes directly in that cgroup at the time of the pass.
See :doc:`/reference/cli/upatch-node-attach` for selection and Inspector
port limits.

To switch modes without restarting a selected process, change
``node.mode`` in the active configuration and run the attach command.
This also updates a hook activated by the startup preload in the main
isolate. Run with ``--remove`` before unloading the signed artifact to
remove the hook from an existing process.

Write a module
--------------

Export a synchronous ``apply({ mode, require })`` function. ``mode`` is
``report`` or ``enforce``. The supplied ``require`` resolves modules from
the application entry point. Check the dependency version before
installing any hook. Return ``applied`` once the hook is in place or
``not_applicable`` if the expected code is absent. Record matching
operations through the application's logs and keep their input out of
log records unless the operator needs it.

Sign the module with ``shirudo build`` or give it ``type = "node"`` in
a Beefile. See :doc:`/reference/cli/build`. The Express example under
:src:`upatches/cve-2024-29041-express/` supports Express 4.18.2 and hooks
the response object shared by the app instances that use that Express
installation.
