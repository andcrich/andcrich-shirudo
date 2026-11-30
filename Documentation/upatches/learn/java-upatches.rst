..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: upatch authors, security reviewers

How Java upatches and java-watch work
=====================================

A Java upatch puts a ``java.lang.instrument`` agent into the JVMs of a
node, and the ``java-watch`` upatch lists the JVMs that run there with
the agents each one opened. The first changes JVMs from userspace and
the second observes them from the kernel, and neither depends on the
other. This page gives the design: the lifecycle of a Java upatch from
its jar to the JVMs it runs in and out of them again, each stage in
detail, then what ``java-watch`` does and how the two views of a JVM
differ. :doc:`/upatches/write/java-agents` is the page to write an agent
from, and :doc:`examples` describes the ``java-watch`` package.

Lifecycle of a Java upatch
--------------------------

.. code-block:: text

   operator                  target                       JVMs

   1 write the agent
   2 shirudo build
       signed .upatch
   3 publish
       package or tree  -->  4 load
                               verify, install the jar,
                               measure java_load
                             5 options file  ---------->  6 a JVM that starts
                                                            premain
                             7 attach  ---------------->  8 a JVM that runs
                                                            agentmain
                                                          9 the agent runs,
                                                            its property is set
                             10 unload
                               measure java_unload,
                               jar replaced, options
                               without the agent          11 the agent stays
                                                             until the JVM exits
                             12 boot
                               init restores the jar
                               and the options

.. list-table::
   :header-rows: 1
   :widths: 5 20 75

   * -
     - Stage
     - What happens
   * - 1
     - Write
     - The agent is a jar whose class a JVM runs. Its two entry points
       call ``Runner``, and its manifest names ``Premain-Class``,
       ``Agent-Class`` and ``Shirudo-Agent-Version: 1``
       (`The class agents run through`_, `The agent version`_).
   * - 2
     - Build
     - ``shirudo build agent.jar`` checks the manifest and signs the jar
       as it is into ``agent.upatch``; ``shirudo build --unload agent
       --java --payload-sha256 <digest>`` signs the directive that
       unloads it. In a package a Beefile upatch with ``type = "java"``
       does both (`From a jar to a signed upatch`_).
   * - 3
     - Publish
     - As for a BPF upatch: the file itself, a package pushed to an OCI
       registry, or an entry of the upatch tree. The target pulls it.
   * - 4
     - Load
     - ``upatch load``, ``bpm install`` or ``bpm tree sync`` checks the
       signature and the version, writes the jar sealed to
       ``/run/shirudo-java/<name>.jar``, archives the upatch and
       measures a ``java_load`` event. From here the upatch is loaded:
       ``upatch list`` and ``status`` show it (`A load`_).
   * - 5
     - Options
     - The load rewrites ``/run/environment.d/shirudo.conf`` with one
       ``-javaagent`` option for each loaded Java upatch
       (`At the start of the JVM`_).
   * - 6
     - Start
     - A JVM that a systemd user manager starts from then on reads the
       options and calls the agent's ``premain`` before ``main``.
   * - 7
     - Attach
     - Where the jar names an ``Agent-Class``, the load asks each JVM
       that already runs to load the agent, through its attach listener
       (`While the JVM runs`_).
   * - 8
     - Take
     - Such a JVM calls the agent's ``agentmain``.
   * - 9
     - Run
     - ``Runner`` installs the agent and sets the system property
       ``shirudo.agent.<name>`` to the upatch's payload digest. A later
       load tells by it that the agent runs there (`The property`_).
   * - 10
     - Unload
     - ``upatch unload``, ``bpm uninstall`` or a tree ``delete``
       measures a ``java_unload`` event, replaces the jar with one whose
       agent does nothing, removes the archive and takes the agent out
       of the options. Another payload under the name, as a new
       release of the agent, takes an unload first and then a load
       (`How long an agent stays`_).
   * - 11
     - Stay
     - No stage takes an agent out of a JVM. Each JVM keeps the agent it
       has, and its property, until it exits.
   * - 12
     - Boot
     - ``/run`` is empty after a reboot. ``init`` verifies each archived
       Java upatch the eventlog records as loaded, and writes its jar
       and the options before any JVM starts. No JVM runs yet, so it
       attaches to nothing.

The upatch and the agent have separate states. The target holds the
first and measures every change of it. Each JVM holds the second, and
the target keeps no record of it.

.. list-table:: A Java upatch on a target
   :header-rows: 1
   :widths: 18 52 30

   * - State
     - What the target holds
     - Entered by
   * - Not loaded
     - Nothing under the name.
     - No load yet.
   * - Loaded
     - The sealed jar, the archived ``.upatch``, a ``java_load`` in the
       register and the eventlog, the agent's option in the options
       file.
     - A load, or ``init`` at boot.
   * - Unloaded
     - A sealed jar whose agent does nothing, until the next boot, and a
       ``java_unload`` in the register and the eventlog. No archive, no
       option.
     - An unload.

.. list-table:: An agent in a JVM
   :header-rows: 1
   :widths: 18 52 30

   * - State
     - What the JVM holds
     - Entered by
   * - Absent
     - No class of the agent, no property.
     - The JVM started without the option and no load reached it.
   * - Installed
     - The agent's classes, what it installed, and the property with
       the payload it came from.
     - ``premain`` at the start, or ``agentmain`` from a load.
   * - Gone
     - Nothing.
     - The JVM exited. Nothing else ends the installed state.

A BPF and a Java upatch share one name space: a load is refused as
``already_loaded`` when a upatch of either kind is loaded under its
name.

The parts
---------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Part
     - Role
   * - The jar
     - The agent. Its manifest names a ``Premain-Class``, an
       ``Agent-Class`` where running JVMs are to take it, and
       ``Shirudo-Agent-Version: 1``.
   * - ``shirudo build``, :src:`tools/shirudo-build/package.c`
     - Checks the manifest and signs the jar into a ``.upatch``, on the
       operator.
   * - :src:`util/jar.c`
     - Reads the manifest from the jar's zip directory, for ``build``
       and for the target.
   * - ``upatch load`` and ``upatch unload``, :src:`builtin-upatch.c`
     - Verify, install, measure, and ask the running JVMs.
   * - :src:`util/java_agent.c`
     - The sealed jar in ``/run/shirudo-java``, the jar an unload
       leaves, and the options file.
   * - :src:`util/java_attach.c`, :src:`util/java_attach_wire.c`
     - The attach to the JVMs already running, and the text HotSpot's
       attach listener takes and answers.
   * - The agent's property
     - ``shirudo.agent.<name>=<payload>``, which the agent sets in its
       JVM.
   * - :src:`upatches/java-agent`
     - The class ``com.shirudo.agent.v1.Runner``, which every agent
       compiles into its jar and calls from its ``premain`` and
       ``agentmain``: it checks the version of the options, runs what
       the agent installs and sets the property.
   * - :src:`upatches/java-watch/java-watch.bpf.c`
     - The BPF programs that list JVMs and the sealed jars they opened.

Nothing of this runs between commands. The target has no process that
watches JVMs: a load asks the JVMs that run at that moment, the options
file reaches those that start later, and ``java-watch`` is BPF programs
on four kernel hooks.

From a jar to a signed upatch
-----------------------------

``shirudo build agent.jar`` signs the jar as it is, with no compiler and
no loader. Before it signs, it reads the manifest's main section and
refuses a jar that:

- names no ``Premain-Class``, with which a JVM given the jar as
  ``-javaagent`` does not start;
- does not say ``Shirudo-Agent-Version: 1``.

It also refuses a file that is no zip archive, a zip64 archive, and a
manifest that is neither stored nor deflated or larger than 1 MiB. On
the target a jar a JVM does not take as an agent would stop every JVM
the options reach, so the operator is the one to see it.

The agent version
-----------------

One number says what shirudo and an agent expect of each other: which
class of the jar a JVM runs, the options shirudo hands the agent, and
the property the agent leaves. Version 1 is a plain agent: its class is
the jar's ``Premain-Class``, and its ``Agent-Class`` where running JVMs
are to take it. The number is ``JAR_AGENT_VERSION`` of
:src:`util/jar.h`, and it appears in three places:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Place
     - Who checks it
   * - ``Shirudo-Agent-Version: 1`` in the manifest's main section
     - ``shirudo build`` refuses a jar that names none, another one, or
       one that is no number. The target refuses a jar that names
       another one or no number, when it loads, verifies or restores the
       upatch, in the ``java_verify`` phase as ``parser_rejected``. It
       takes a jar that names none, which was signed before there was a
       version.
   * - ``1:`` at the start of the agent's options
     - ``Runner`` refuses options that start with anything else.
   * - ``v1`` in the package of ``Runner``
     - Nobody. It keeps a jar of a later version from running this
       class.

In the manifest the number is decimal, from 1 to 2\ :sup:`32` - 1, on
one line, without a leading zero. A value continued on a second line is
refused: a JVM joins the lines and would read another number than the
one on the attribute's line.

A change to any of the three things the version stands for takes the
next number. A jar whose agent a running JVM can take out again, with a
class of shirudo's as its ``Premain-Class``, would be such a change.
``build`` of this version signs no such jar, and a target of this
version refuses one instead of installing it as a plain agent.

A load
------

.. code-block:: text

   shirudo upatch load agent.upatch
    |- java_apply()
    |   |- java_verify()           the signature, against the .bpf keyring
    |   |- java_version_taken()    no version, or version 1
    |   \- java_agent_install()    /run/shirudo-java/<name>.jar, sealed
    |- the archive, and java_load in the measurement register
    |- java_agents_sync()          /run/environment.d/shirudo.conf
    \- java_attach_loaded()        the JVMs that run, after the register
                                   lock is dropped

The first three steps are what a BPF upatch has as well, with the
signature checked in userspace against the certificates the ``.bpf``
keyring holds, because a jar has no loader for the kernel to verify. The
seal label on the jar keeps it as signed: no task without shirudo's
runtime authority can write, rename or remove it
(:doc:`/internals/seal`).

The steps up to the measurement decide whether the load succeeds. A
failure to write the options file is a warning: the upatch is loaded and
measured, and JVMs that start do not see the agent. The attach fails no
load either. What a JVM answers is no state of the target's, so nothing
of it is measured, and a JVM that is not reached is a warning.

``bpm install`` and ``bpm tree sync`` load through the same path and ask
the JVMs the same way. A load that finds its payload already loaded, as
an install retried after a stop finds it, takes the load for done and
still asks the JVMs: the stop can have come after the measurement and
before the attach.

How an agent enters a JVM
-------------------------

At the start of the JVM
~~~~~~~~~~~~~~~~~~~~~~~

The options file sets ``JAVA_TOOL_OPTIONS`` with one option for each
loaded Java upatch:

.. code-block:: text

   -javaagent:/run/shirudo-java/<name>.jar=1:shirudo.agent.<name>=<payload>

shirudo writes the file and reads it nowhere. systemd's user managers
read ``environment.d`` when they start and pass the variable to what
they start, and a JVM reads it when it starts and calls the agent's
``premain`` before ``main``. A JVM that a system service, a container or
a login without a user manager starts does not see the options.

While the JVM runs
~~~~~~~~~~~~~~~~~~

A JVM that runs when the upatch loads has read its options already. When
the jar names an ``Agent-Class``, the load goes to each of them through
HotSpot's attach listener, as ``jcmd`` does:

.. code-block:: text

   upatch load                              JVM
   java_attach_running()
    |- /proc: every process that maps libjvm.so
    |- jvm_prepare()
    |   |- the jar's path names the same file
    |   |  in the JVM's root, or the JVM is
    |   |  left out
    |   |- /tmp/.attach_pid<pid> created
    |   \- SIGQUIT, by a pidfd, only to a
    |      process that handles it
    |                                       opens /tmp/.java_pid<pid>
    \- jvm_attach()
        |- agent_runs()
        |   "properties"
        |                                   every system property
        |   has it, this payload:  present
        |   has it, another one:   left alone
        \- agent_load()
            "load instrument false <jar>=1:<property>"
                                            agentmain(), the property
            "0"

The load prepares up to 64 JVMs at a time, so that their listeners
start while it waits, up to five seconds for each batch. It waits up to
30 seconds for an answer, and reads at most 4096 bytes of an answer and
256 KiB of the properties. It removes the file it created in the JVM's
``/tmp``.

The JVM and everything it answers belong to the JVM's user, who may be
the adversary, so the load takes the answer as untrusted input
(T15 in :doc:`/security/threat-model`). It reads the JVM's ``/proc``
entries through a descriptor of the process, takes the listener only
for a socket of the JVM's user, and connects with the effective user
and group of the JVM while its real and saved IDs stay root's, so that
user can neither signal nor trace it meanwhile.

Each JVM ends in one of three counts, which the report has as
``java_attach``:

.. list-table::
   :header-rows: 1
   :widths: 16 84

   * - Count
     - The JVM
   * - ``attached``
     - Ran the agent's ``agentmain``, which returned: ``agent loaded
       into running JVM <pid>``.
   * - ``present``
     - Has the property with this payload. Nothing is printed.
   * - ``unreached``
     - ``JVM <pid> runs without the agent until it restarts``, with the
       reason: it does not see the jar under its path, as in a
       container; it starts no attach listener, as with
       ``-XX:+DisableAttachMechanism``, or handles no ``SIGQUIT``, as
       with ``-Xrs`` on a JVM that opens no listener at its start; it
       refused the load, as with ``-XX:-EnableDynamicAgentLoading``; its
       ``agentmain`` threw; or a step failed. Or ``JVM <pid> runs an
       earlier agent of this name until it restarts``, for one that has
       the property with another payload.

A jar without an ``Agent-Class`` is attached to nothing, and its report
has no ``java_attach``.

The property
------------

Both ways hand the agent the same options. ``1`` is the agent version,
the number the jar's manifest names, and the rest is the system property
the agent sets once it is installed. One number stands for the jar, its
options and its property.

The property is how a load knows a JVM without keeping state about it.
The value is the upatch's payload digest, so the load tells three cases
apart:

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - The JVM's property
     - What the load does
   * - Absent
     - Asks the JVM to load the agent: ``attached``, or ``unreached``
       with the reason.
   * - This payload
     - Nothing. The agent runs there: ``present``.
   * - Another payload
     - Nothing. The JVM runs the agent of an earlier load and is named
       in a warning: ``unreached``.

The JVM's user can set the property without the agent. That keeps the
agent out of that user's own JVM, which the user can do with the JVM's
options as well.

The class agents run through
----------------------------

The agents do not check the version or set the property themselves.
Each calls ``com.shirudo.agent.v1.Runner`` from its two entry points and
hands it what the agent installs:

.. code-block:: java

   public static void premain(String options, Instrumentation inst) throws Exception {
       Runner.premain("my-agent", options, () -> install(inst));
   }

   public static void agentmain(String options, Instrumentation inst) throws Exception {
       Runner.agentmain(options, () -> install(inst));
   }

.. list-table::
   :header-rows: 1
   :widths: 30 35 35

   * - Options
     - ``Runner.premain()``
     - ``Runner.agentmain()``
   * - ``1:<key>=<value>``
     - Runs the install, then sets the property.
     - Runs the install, then sets the property.
   * - Another version, or no ``<key>=``
     - Prints ``<name>: options are not of Shirudo-Agent-Version 1:
       <options>`` and returns. The JVM starts without the agent.
     - Throws. The JVM answers that the agent failed, and the load
       counts it ``unreached``.
   * - None, as from a ``-javaagent`` written by hand
     - Runs the install and sets nothing.
     - Runs the install and sets nothing.
   * - The install throws
     - The exception passes through and ends the JVM. No property.
     - The exception passes through to the JVM's answer. No property.

``premain`` and ``agentmain`` differ in the second row because an
exception from ``premain`` ends the JVM, and a JVM that does not start
is worse than one that starts without the agent.

The class is one source file, :src:`upatches/java-agent`, written for
Java 8 and without dependencies. It is no jar of its own and nothing of
it is installed on a target: each agent's build compiles it into the
agent's jar, :src:`upatches/java-base64/build.sh` with ``javac``,
:src:`upatches/java-sql-inj/agent/pom.xml` as a second source
directory. The jars of a JVM's agents share one class path, and the JVM
takes a class from the first jar that has it, for every agent. The
package carries the version for that reason: every copy named ``v1`` is
the same class, and a jar of a later version brings one under another
name.

How long an agent stays
-----------------------

An agent leaves a JVM when the JVM exits, and at no other time. A JVM
never gives up a class it loaded, and shirudo asks no agent to undo what
it installed.

.. code-block:: text

   upatch unload agent.unload.upatch
    |- java_unload in the measurement register
    |- the jar replaced by one whose premain does nothing, sealed
    |- the archive removed
    \- the options file without the agent

The JVMs that have the agent keep it and its property. The jar stays in
place, until the next boot, because a user manager started before the
unload still names it and a JVM does not start when a ``-javaagent`` jar
is missing. Its one class, ``shirudo.Unloaded``, has a ``premain`` that
returns.

A load of another payload under the same name, as a new release of an
agent is, does not replace the agent in a JVM that has the earlier one.
An attach would run the ``agentmain`` of the class the JVM already
loaded, whatever the jar holds by then. After such a load a node has
JVMs with the earlier agent, JVMs that took the later one from the
attach, and JVMs that start with the later one. The property's value
tells them apart.

At boot ``init`` writes the jars and the options of the archived Java
upatches before any JVM starts, and attaches to nothing.

What java-watch does
--------------------

The options and the attach both miss JVMs, and neither leaves a list of
the ones they missed. ``java-watch`` is a BPF upatch that keeps that
list in the kernel. It:

- lists every JVM that runs on the node, with its process ID, user,
  cgroup, mount namespace and the ``libjvm.so`` it mapped;
- records, for each JVM, the sealed agent jars it opened, up to four;
- finds the JVMs that already run when it is loaded;
- drops a JVM from the list when its process exits or executes another
  program;
- counts the JVMs known to have no agent, those whose agents it cannot
  know, and those it could not list;
- hands the whole list to ``shirudo upatch map java-watch jvms`` and to
  the map export, each time they read.

It enforces nothing and changes no JVM. Every program observes, and the
LSM programs return the result they were given.

What counts
~~~~~~~~~~~

A JVM is a process that maps a file named ``libjvm.so`` executable. An
agent is a file ``<name>.jar`` in a directory named ``shirudo-java``
that carries shirudo's seal label, opened by a thread of that JVM. Only
a task with runtime authority can set the label, so a copy of the jar
elsewhere, or a jar root puts into a directory of that name, does not
count. The directory is matched by its name, so the jar seen through a
bind mount in a container counts.

A JVM with at least one such agent is ``patched``. The JVM opens a
``-javaagent`` jar before ``main`` runs and stops if the agent's
``premain`` throws, so a patched JVM that keeps running ran the agent.

The programs
~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 30 26 44

   * - Program
     - Section
     - Role
   * - ``shirudo_test__java_watch``
     - ``syscall``
     - Runs once after the attachment, allocates the table and lists the
       JVMs already running from the mappings of every process.
   * - ``jw_mmap_file``
     - ``lsm/mmap_file``
     - A process maps ``libjvm.so`` executable: it takes a slot.
   * - ``jw_file_open``
     - ``lsm.s/file_open``
     - A JVM opens a sealed agent jar: the slot records it.
   * - ``jw_exec``
     - ``lsm/bprm_committed_creds``
     - The process executes another program: its slot is freed.
   * - ``jw_exit``
     - ``tp_btf/sched_process_exit``
     - The last thread of the process exits: its slot is freed.
   * - ``shirudo_serialize__jvms``
     - ``syscall``
     - ``shirudo upatch map java-watch jvms`` and the map export read
       the table through it.

One JVM in the list
~~~~~~~~~~~~~~~~~~~

.. code-block:: text

   the JVM                              java-watch

   maps libjvm.so, executable    -->    jw_mmap_file: takes one of 512
                                        slots, fills pid, user, cgroup,
                                        mount namespace, libjvm.so
   opens /run/shirudo-java/x.jar -->    jw_file_open: the file is *.jar
                                        in a shirudo-java directory and
                                        carries the seal label: the slot
                                        records the jar, the JVM is
                                        patched
   executes another program      -->    jw_exec: the slot is freed
   exits                         -->    jw_exit: the slot is freed

The table lives in a BPF arena and is the set of JVMs that run now, not
an interval of events: a read takes nothing away, and the map export
sends the whole list every time it runs. Runs on several CPUs share the
slots without a lock. A JVM takes a slot by compare-and-swap, an exit
or an exec frees it into the next generation, and the serializer drops
a record that changed while it read.

A JVM that ``java-watch`` found running when it was itself loaded opened
its ``-javaagent`` jars before any hook could see them. Its agents are
not known, and it is ``patched`` only once it opens an agent. After a
reboot ``init`` restores ``java-watch`` before any JVM starts, so this
is a gap of the first load only.

What a read returns
~~~~~~~~~~~~~~~~~~~

.. code-block:: console

   $ sudo shirudo upatch map java-watch jvms --json

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Field
     - Content
   * - ``jvms[].pid``
     - The process ID in the initial PID namespace.
   * - ``jvms[].euid``
     - The effective user ID of the thread that mapped ``libjvm.so``.
   * - ``jvms[].started_unix_nano``
     - When the process started.
   * - ``jvms[].seen_unix_nano``
     - When it mapped ``libjvm.so``, or the time of the load for a JVM
       the load found running.
   * - ``jvms[].cgroup_id``
     - Its cgroup, which names the service or the container.
   * - ``jvms[].mnt_ns``
     - The inode number of its mount namespace.
   * - ``jvms[].libjvm``
     - ``{dev, ino}`` of the ``libjvm.so`` it mapped, which names the
       JDK.
   * - ``jvms[].agents``
     - Up to four agents, each ``{name, name_truncated, ino}``, the
       jar's file name cut to 39 bytes.
   * - ``jvms[].agents_known``
     - False for a JVM the load found running.
   * - ``jvms[].patched``
     - Whether ``agents`` names one. Absent for a JVM with
       ``agents_known`` false and no agent.
   * - ``jvms[].more_agents``
     - Whether it opened agents past the fourth.
   * - ``unpatched``
     - The number of JVMs known to have no agent.
   * - ``unknown``
     - The number of JVMs the load found running that have no agent
       recorded.
   * - ``overflow``
     - JVMs that found no free slot and are not listed. A JVM looks at
       the 16 slots its process ID selects.
   * - ``scan_skipped``
     - Processes the load could not read, which may be JVMs it does not
       list.

Where the two meet
~~~~~~~~~~~~~~~~~~

``java-watch`` knows nothing of Java upatches, and a load knows nothing
of ``java-watch``. They meet at one point: a JVM opens the jar to load
the agent, whether it starts with the option or takes the agent from an
attach, and that open is what ``jw_file_open`` records. The ``unpatched``
JVMs are the ones a Java upatch did not reach: started before the load
and not reached by the attach, started by something that is no user
manager, running in a container that does not see the jar, or started
with a ``JAVA_TOOL_OPTIONS`` that another file replaced.

The package's Beefile has a tree entry for ``java-watch`` without a
selector, so a signed upatch tree takes it to every node that syncs the
tree, beside the Java upatches it watches.

Two views of one JVM
--------------------

.. list-table::
   :header-rows: 1
   :widths: 24 38 38

   * -
     - The agent's property
     - ``java-watch``
   * - Who writes it
     - The agent, in its JVM
     - BPF programs, in the kernel
   * - What it says
     - The agent of this payload was installed
     - The JVM opened a sealed jar of this name
   * - Who reads it
     - ``upatch load``, through the attach listener
     - ``upatch map`` and the map export
   * - Who can forge it
     - The JVM's user
     - Nobody without runtime authority: the seal label is checked in
       the kernel
   * - What it misses
     - A JVM without an attach listener cannot be asked
     - A JVM started before ``java-watch`` loaded, a JVM whose
       ``libjvm.so`` has another name

The jar an unload leaves is sealed and has the agent's name. A JVM that
starts with it, from a user manager older than the unload, is listed
with that agent although its ``premain`` did nothing, and has no
property.

Where it stops
--------------

- An agent does what Java code in the JVM can do, and the application
  can undo it. It is a mitigation inside the application, not a boundary
  the kernel enforces (R24 in :doc:`/security/threat-model`).
- An agent stays in the JVMs that have it past an unload, a purge and a
  key revocation, until each JVM restarts.
- A load reaches a running JVM only where the jar names an
  ``Agent-Class``, the JVM sees the jar under its path, has an attach
  listener and allows a dynamic agent load.
- Nothing replaces or removes an agent in a running JVM. A jar whose
  agent can be taken out again is another form of jar, with another
  ``Shirudo-Agent-Version``.
- ``java-watch`` lists a JVM by the file name of its ``libjvm.so`` and
  an agent by an opened sealed jar. An opened jar says the JVM loaded
  the agent, not that the agent still guards what it patched.
