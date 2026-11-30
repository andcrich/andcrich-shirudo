/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * A Java agent loaded into the JVMs already running, through the attach
 * listener of each: what a -javaagent option does for a JVM that starts.
 */

#ifndef SHIRUDO_UTIL_JAVA_ATTACH_H
#define SHIRUDO_UTIL_JAVA_ATTACH_H

#include <stddef.h>
#include <sys/types.h>

#include <shirudo/misc.h>
#include <shirudo/types.h>

enum java_attach_result {
	/* The JVM ran the agent's agentmain, which returned. */
	JAVA_ATTACH_RESULT_LOADED,
	/* The JVM has the agent's property with this load's value: the agent runs in it. */
	JAVA_ATTACH_RESULT_PRESENT,
	/* It has the property with another value: an agent of an earlier load runs in it. */
	JAVA_ATTACH_RESULT_OLDER,
	/* The jar's path names another file, or none, where the JVM runs. */
	JAVA_ATTACH_RESULT_JAR_UNSEEN,
	/* No handler for SIGQUIT, or no listener socket in time after one. */
	JAVA_ATTACH_RESULT_NO_LISTENER,
	/* The listener or the JVM refused the load; text says why. */
	JAVA_ATTACH_RESULT_REFUSED,
	/* The agent was found and failed; code is what it returned. */
	JAVA_ATTACH_RESULT_AGENT_FAILED,
	/* A step failed with err. */
	JAVA_ATTACH_RESULT_ERROR,
};

struct java_attach_event {
	pid_t			pid;
	enum java_attach_result	result;
	int			err;		/* errno (>0) of an ERROR */
	__s64			code;
	/* What the JVM answered, not terminated and not sanitized. */
	const char		*text;
	size_t			text_len;
};

typedef void (*java_attach_cb)(const struct java_attach_event *ev, void *ctx);

/*
 * The jar at jar_path, an absolute path the JVMs resolve as well, loaded
 * as an agent into each of the n processes that is a JVM, and cb called
 * for each of those; a process that is none, or that exits meanwhile,
 * gets no call. property is "<key>=<value>", the system property the
 * agent sets in its JVM and, after JAR_AGENT_VERSION, the options it is
 * handed. A JVM is asked only when it sees the file open on jar_path here
 * under that path and does not have the property already. 0, or -errno when the jar cannot be read,
 * property is no such string, or this process could not take back its own
 * credentials, after which nothing more is attached.
 */
int java_attach_pids(const pid_t *pids, size_t n, const char *jar_path, const char *property,
		     java_attach_cb cb, void *ctx) __must_check;

/* java_attach_pids() of every process /proc lists but this one. */
int java_attach_running(const char *jar_path, const char *property, java_attach_cb cb,
			void *ctx) __must_check;

#endif /* SHIRUDO_UTIL_JAVA_ATTACH_H */
