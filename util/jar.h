/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The manifest attributes of a jar that make it a Java agent.
 */

#ifndef SHIRUDO_UTIL_JAR_H
#define SHIRUDO_UTIL_JAR_H

#include <stddef.h>

#include <shirudo/misc.h>
#include <shirudo/types.h>

/*
 * What shirudo and a Java agent expect of each other: the agent's class is
 * the one the manifest names for a JVM to run, it takes the options
 * shirudo hands it, which start with this version, and it sets the system
 * property they name once it is installed.
 */
#define JAR_AGENT_VERSION	1u

/*
 * Whether the jar's manifest names a Premain-Class, without which a JVM
 * given the jar as -javaagent does not start: 0 when it does, -ENOENT
 * for no manifest or no such attribute, -ENOTSUP for a zip64 archive or
 * a manifest neither stored nor deflated, -EFBIG for a manifest past
 * 1 MiB, -EINVAL for a file that is no zip archive or a damaged one.
 */
int jar_premain_class(const __u8 *jar, size_t len) __must_check;

/*
 * Whether the manifest names an Agent-Class, without which a running JVM
 * refuses the jar as an agent to attach: the returns of
 * jar_premain_class().
 */
int jar_agent_class(const __u8 *jar, size_t len) __must_check;

/*
 * The Shirudo-Agent-Version of the jar's manifest: 0 with *version, -ENOENT
 * for a jar that names none, -EBADMSG for one that is no decimal number
 * from 1 up, on one line, or the other returns of jar_premain_class().
 */
int jar_agent_version(const __u8 *jar, size_t len, __u32 *version) __must_check;

#endif /* SHIRUDO_UTIL_JAR_H */
