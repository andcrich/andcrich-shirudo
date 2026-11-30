..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: upatch authors, operators, security reviewers

Java agent upatches
===================

A Java agent upatch ships a ``java.lang.instrument`` agent, a ``.jar``
with a ``Premain-Class`` in its manifest, the way a BPF upatch ships a
program: signed by the operator, loaded and unloaded by signed
artifacts, measured into the register and restored at boot. What it
patches is the JVMs that load the agent, not the kernel.

Build and ship
--------------

``shirudo build agent.jar`` signs the jar into ``agent.upatch``, and
``shirudo build --unload agent`` signs its directive (see
:doc:`/reference/cli/build`). In a package, a Beefile upatch with
``type = "java"`` and a ``.jar`` source does the same (see
:doc:`/reference/formats/beefile`), and its ``[upatches.tree]`` entry
publishes it through a tree as it does a BPF upatch. The container
carries no loader: its signed data holds the name, the payload type and
the jar (:doc:`/reference/formats/upatch-format`).

The jar must name a ``Premain-Class`` in its manifest and say
``Shirudo-Agent-Version: 1`` there, and with its signature fit the
16 MiB a ``.upatch`` may have; ``build`` refuses one that does not. A
jar that also names an ``Agent-Class`` in the main section of its
manifest is loaded into the JVMs that already run when the upatch loads
(see :ref:`java-agents-running`); one without it reaches only the JVMs
that start later.

On the target
-------------

``shirudo upatch load agent.upatch``, a ``bpm install`` of the
package, or a ``bpm tree sync`` that takes its ``add``:

#. checks the signature over the signed data against the certificates
   of the authenticated runtime that the ``.bpf`` keyring holds, as the
   kernel does for a BPF loader, and the signed name, payload type and
   payload digest;
#. writes the jar, sealed, to ``/run/shirudo-java/agent.jar``, mode
   ``0644``, archives the upatch and measures a ``java_load`` event;
#. writes ``/run/environment.d/shirudo.conf`` with one
   ``-javaagent:/run/shirudo-java/<name>.jar=1:shirudo.agent.<name>=<payload>``
   for each loaded Java upatch, in name order, appended to the
   ``JAVA_TOOL_OPTIONS`` that ``environment.d`` files sorting before it
   set. ``<payload>`` is the upatch's payload digest in hex;
#. asks each JVM that already runs to load the agent, when the jar
   names an ``Agent-Class`` (see :ref:`java-agents-running`).

``shirudo upatch unload agent.unload.upatch``, or a tree ``delete``,
measures a ``java_unload`` event, replaces the jar with one whose agent
does nothing, removes the archive, and rewrites the options without the
agent. At boot ``init`` verifies each archived Java upatch the eventlog
records as loaded and writes its jar and the options, which ``/run``
carries to the root file system. A later run of ``init`` in the same
boot leaves a jar that is the archived one in place, and refuses one
that is missing or another as tampered, as it refuses a BPF upatch
without its pins. ``upatch list`` and ``status`` show a Java
upatch loaded while its installed jar is the archived one; ``status``
reports one whose jar is missing or another under ``UpatchesMeasured``,
and a jar no archive backs, which a load stopped before its archive
leaves until the next upatch command replaces it.

A BPF and a Java upatch share one name space: a load is refused as
``already_loaded`` when a upatch of either kind is loaded under its name.

.. _java-agents-property:

The agent's property
--------------------

shirudo hands the agent one string as its options, the argument of its
``premain``:

.. code-block:: text

   1:shirudo.agent.<name>=<payload>

``1`` is the agent version, the version of what shirudo and an agent
expect of each other, and the rest the system property the agent sets
once it is installed, with the upatch's payload digest as its value. The
property says, in the JVM itself, that the agent runs there and from
which upatch: ``jcmd <pid> VM.system_properties`` shows it.

The class ``com.shirudo.agent.v1.Runner`` of
:src:`upatches/java-agent` checks the version, runs what the agent
installs and sets the property. Compile its source into the agent's jar
with the agent, as :src:`upatches/java-base64/build.sh` does, and call
it from the agent's entry points:

.. code-block:: java

   public static void premain(String options, Instrumentation inst) throws Exception {
       Runner.premain("my-agent", options, () -> install(inst));
   }

   public static void agentmain(String options, Instrumentation inst) throws Exception {
       Runner.agentmain(options, () -> install(inst));
   }

- Options of another version install nothing. ``Runner.premain()``
  prints why under the agent's name and returns, so that the JVM starts:
  an exception from ``premain`` ends the JVM. ``Runner.agentmain()``
  throws, and the JVM answers that the agent failed.
- The property is set after the install returned, not before. An
  exception from the install passes through, and no property is set.
- With no options, as from a ``-javaagent`` written by hand, the agent
  installs and no property is set.

The jars of a JVM's agents share one class path, and the JVM takes the
class from the first of them it loads, for every agent. Its package
carries the version for that reason.

shirudo passes nothing else, and a upatch has no options of its own.

The jar's manifest names the agent version too, in its main section:

.. code-block:: text

   Shirudo-Agent-Version: 1

Version 1 is what this page describes: the agent's class is the jar's
``Premain-Class``, it takes these options and sets the property. The
number is decimal, from 1 up, on one line. ``shirudo build`` signs only
version 1 and refuses a jar that names another or none, so that a later
form of an agent's jar can be told from this one. A target refuses to
load, verify or restore a Java upatch whose jar names another version
than the one it takes, as ``parser_rejected``, and takes a jar signed
before there was a version, which names none, as version 1.

.. _java-agents-running:

JVMs already running
--------------------

A ``-javaagent`` option is read when a JVM starts. For the JVMs that run
when a Java upatch loads, ``load`` uses the attach mechanism of the
HotSpot JVM, the one ``jcmd`` and ``jstack`` use: the JVM opens a
socket, its attach listener, and loads the agent a client names there.
It then runs the ``agentmain`` method of the jar's ``Agent-Class``
instead of the ``premain`` of its ``Premain-Class``. ``load`` does this
in its own process, after the upatch is archived and measured, and
runs no other program for it. A package install or a tree add that
finds the payload already loaded, as one retried after a stop, asks the
JVMs again: those that have the agent are left alone, and one the first
attempt did not get to takes it.

A JVM is a process that maps a file named ``libjvm.so`` executable, as
it is for ``java-watch``. For each one ``load``:

#. checks that ``/run/shirudo-java/<name>.jar`` names the installed jar
   where the JVM runs. A JVM in a container that does not mount that
   directory cannot open the jar and is left alone;
#. creates ``.attach_pid<pid>`` in the JVM's ``/tmp``, owned by the
   JVM's user, and sends the JVM ``SIGQUIT``, on which HotSpot looks for
   that file and opens ``.java_pid<pid>``, its listener. A JVM whose
   listener is open already gets no signal. ``<pid>`` is the process ID
   in the JVM's own PID namespace;
#. waits up to five seconds for the listener and connects to it with the
   effective user and group of the JVM, the only client a Java 8 JVM
   takes;
#. asks it for the JVM's system properties and looks for the agent's,
   ``shirudo.agent.<name>`` (:ref:`java-agents-property`). A JVM that
   has it with this upatch's payload runs the agent and is left alone.
   One that has it with another payload runs the agent of an earlier
   load under the name and is left alone as well, with a warning;
#. connects again and asks every other JVM to load the jar, with the
   property as the agent's options;
#. reads the JVM's answer, which comes once ``agentmain`` returned, for
   up to 30 seconds, and removes the file it created.

``load`` sends ``SIGQUIT`` only to a process that has a handler for it:
the signal ends any other process, a JVM started with ``-Xrs`` among
them. A current JVM started with ``-Xrs`` opens its listener when it
starts and is asked there; an older one is not reached. It names the
process by a descriptor, not by its ID, so the signal cannot reach a
process that took the ID over.

``load`` prints one line for each JVM it loaded the agent into and one
for each it did not reach, and the three counts. The report has them as
``java_attach`` (:ref:`upatch-report`). A JVM that is not reached does
not fail the load: the upatch is loaded and measured, and that JVM runs
without the agent until it restarts with the options. These JVMs are not
reached:

- one that does not see the jar, as in most containers;
- one started with ``-XX:+DisableAttachMechanism``, which prints its
  threads on ``SIGQUIT`` and opens no listener, and one started with
  ``-Xrs`` that opened no listener at its start, which gets no signal;
- one that refuses the load. Java 21 and later print a warning when an
  agent is loaded this way, and a JVM started with
  ``-XX:-EnableDynamicAgentLoading`` refuses it;
- one whose ``agentmain`` throws or is missing;
- one that has the property with another payload: ``JVM <pid> runs an
  earlier agent of this name until it restarts``.

A JVM that has the agent and opens no listener, as one started with it
and with ``-XX:+DisableAttachMechanism``, cannot be asked for its
properties and is counted as not reached.

Nothing of this is measured: what a JVM answers is no state of the
target's, and the JVM's user writes it. ``load`` treats the answer as
untrusted input, reads at most 4096 bytes of it, 256 KiB of the
properties, and prints its text only cut and sanitized. The JVM's user
can set the property without the agent, which keeps the agent out of
that user's own JVM, as its options do. Boot restore attaches to
nothing, as it runs before any JVM starts.

An agent stays in a JVM until the JVM restarts, also past an unload: a
JVM never gives up a class it loaded, and nothing asks an agent to undo
what it installed. A load of the same payload therefore counts a JVM
that still has the agent as having it. A load of another payload under
the name, as a new release of the agent is, does not ask such a JVM:
its ``agentmain`` would be the one of the class the JVM already loaded,
whatever the new jar holds. That JVM runs the earlier agent until it
restarts, and ``load`` says so.

What reaches a JVM
------------------

The seal keeps the jar as signed: no task without runtime authority can
write, rename or remove it. The options file is not sealed, and what
reads it is outside shirudo:

- systemd's user managers read ``environment.d`` and pass the options
  to the JVMs they start. A system service, a container or a login that
  no user manager starts does not see them; such a JVM needs the same
  ``-javaagent`` in its own unit or command line.
- A JVM reads ``JAVA_TOOL_OPTIONS`` when it starts. One already running
  takes the agent only through its attach listener, when the jar names
  an ``Agent-Class`` and the JVM is one ``load`` reaches
  (:ref:`java-agents-running`); any other keeps the agents it started
  with until it restarts.
- A user manager reads ``environment.d`` when it starts. One started
  before a load does not name the agent in the JVMs it starts, and one
  started before an unload still names it. A JVM does not start when a
  ``-javaagent`` jar is missing, so an unload leaves a jar in place whose
  agent does nothing, until the next boot.
- An ``environment.d`` file that sorts after ``shirudo.conf`` and sets
  ``JAVA_TOOL_OPTIONS`` without ``${JAVA_TOOL_OPTIONS}`` in its value
  drops the agents.
- Root, or the user who starts the JVM, can set ``JAVA_TOOL_OPTIONS`` or
  edit the file, and so start a JVM without the agent, and can start it
  with ``-XX:+DisableAttachMechanism`` so that a later load does not
  reach it either.
- A Java 8 JVM reads at most 1024 bytes and 64 options from
  ``JAVA_TOOL_OPTIONS`` and drops options past that without an error
  (JDK-8288483). Each agent adds its ``-javaagent`` option, 116 bytes
  and twice its name, to what other ``environment.d`` files set: seven
  agents with names of ten bytes fill the 1024. Keep the agents few and
  their names short where Java 8 runs.

The ``java-watch`` package of :src:`upatches/java-watch` lists the
JVMs that run on a node and, for each, the jars of ``/run/shirudo-java``
it opened, so that the JVMs these options did not reach show up in the
map export (see :doc:`/upatches/learn/examples`).
:doc:`/upatches/learn/java-upatches` follows an agent from its jar into
the JVMs and says how the two fit together.

An agent does what Java code in the JVM can do: it is a mitigation
inside the application, not a boundary the kernel enforces. A BPF upatch
is the tool for a policy that root must not be able to step around.

A Java agent cannot report to a BPF upatch: the BPF LSM refuses
``BPF_OBJ_GET`` and ``BPF_PROG_TEST_RUN`` to every task but shirudo, so
an agent's telemetry goes through the JVM's own logging.
