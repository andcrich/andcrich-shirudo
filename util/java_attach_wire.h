/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What a HotSpot attach listener is sent and answers for the load of a
 * Java agent, and what /proc tells of the JVM to send it to.
 */

#ifndef SHIRUDO_UTIL_JAVA_ATTACH_WIRE_H
#define SHIRUDO_UTIL_JAVA_ATTACH_WIRE_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/misc.h>
#include <shirudo/types.h>

/* The most of a reply a load reads; a longer one is cut there. */
#define JAVA_ATTACH_REPLY_MAX	4096u

/*
 * The request of protocol 1 that has a JVM load jar_path as a Java agent
 * and hand it options, or none for NULL: the version, the command and its
 * three arguments, each ended by a NUL. Its length in out, or -EINVAL for
 * a relative path or one with an '=', which the JVM would take for the
 * start of the agent's options, or -E2BIG when it does not fit in cap
 * bytes.
 */
int java_attach_load_request(const char *jar_path, const char *options, char *out,
			     size_t cap) __must_check;

/*
 * The request of protocol 1 for a JVM's system properties. Its length in
 * out, or -E2BIG.
 */
int java_attach_properties_request(char *out, size_t cap) __must_check;

/*
 * The value of the property key in the len bytes of a listener's answer
 * to java_attach_properties_request(): a status line, then the properties
 * as java.util.Properties stores them, a "key=value" line each. 0 with
 * the value in *val and *val_len, which point into buf, -ENOENT when the
 * answer has no complete line of key, -ENOTSUP when the listener refused
 * the request, or -EPROTO for an answer that has no status line. A key or
 * a value that Properties writes with an escape is not found.
 */
int java_attach_property_parse(const char *buf, size_t len, const char *key,
			       const char **val, size_t *val_len) __must_check;

enum java_attach_outcome {
	JAVA_ATTACH_LOADED,		/* the agent's agentmain returned */
	JAVA_ATTACH_REFUSED,		/* the listener refused the command */
	JAVA_ATTACH_AGENT_FAILED,	/* the agent was found and failed */
	JAVA_ATTACH_LOAD_FAILED,	/* the JVM said why it loaded nothing */
};

struct java_attach_reply {
	enum java_attach_outcome	outcome;
	/* The listener's status when refused, the agent's return when failed. */
	__s64				code;
	/* The text after the status line, not terminated, for messages. */
	const char			*text;
	size_t				text_len;
};

/*
 * The len bytes of a listener's answer to java_attach_load_request(): a
 * status line, then "return code: <n>" from Java 9 on or "<n>" from Java
 * 8, or the text of an error. 0 with *r filled, or -EPROTO for an answer
 * that has no status line. Nothing past len is read; text points into
 * buf.
 */
int java_attach_reply_parse(const char *buf, size_t len,
			    struct java_attach_reply *r) __must_check;

struct java_proc_status {
	__u32	euid;
	__u32	egid;
	__u32	tgid;
	/* The process ID in its own, innermost PID namespace. */
	__u32	nspid;
	/* Whether it has a handler for SIGQUIT, which is what starts a listener. */
	bool	catches_quit;
};

/*
 * The len bytes of /proc/<pid>/status: 0 with *st filled, or -EPROTO when
 * the Uid, Gid, Tgid or SigCgt line is missing or one of them or the
 * NSpid line malformed. Without an NSpid line, as on a kernel without PID
 * namespaces, nspid is the Tgid.
 */
int java_proc_status_parse(const char *buf, size_t len,
			   struct java_proc_status *st) __must_check;

/*
 * Whether one line of /proc/<pid>/maps, len bytes without its newline,
 * maps a file named libjvm.so executable, as a JVM does.
 */
bool java_maps_line_is_libjvm(const char *line, size_t len);

#endif /* SHIRUDO_UTIL_JAVA_ATTACH_WIRE_H */
