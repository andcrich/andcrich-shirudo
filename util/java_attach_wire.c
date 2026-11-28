// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The bytes of a HotSpot attach load and its answer, and the lines of
 * /proc that say a process is a JVM and how to reach its listener.
 */

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "java_attach_wire.h"

/*
 * Protocol 1, which every HotSpot since Java 6 takes: a load names the
 * agent library, whether that name is a path, and the library's options,
 * which for the instrument library are the jar's path.
 */
static const char load_head[] = "1\0load\0instrument\0false";

/* The command and its three arguments, all empty. */
static const char properties_request[] = "1\0properties\0\0\0";

static const char return_code[] = "return code: ";

int java_attach_load_request(const char *jar_path, const char *options, char *out, size_t cap)
{
	size_t path_len = strlen(jar_path), options_len = options ? strlen(options) + 1 : 0, len;

	if (jar_path[0] != '/' || strchr(jar_path, '='))
		return -EINVAL;
	len = sizeof(load_head) + path_len + options_len + 1;
	if (len > cap)
		return -E2BIG;
	memcpy(out, load_head, sizeof(load_head));
	out += sizeof(load_head);
	memcpy(out, jar_path, path_len + 1);
	if (options) {
		out[path_len] = '=';
		memcpy(out + path_len + 1, options, options_len);
	}
	return (int)len;
}

int java_attach_properties_request(char *out, size_t cap)
{
	if (sizeof(properties_request) > cap)
		return -E2BIG;
	memcpy(out, properties_request, sizeof(properties_request));
	return (int)sizeof(properties_request);
}

static size_t line_len(const char *s, size_t len)
{
	return span_until(s, len, "\n");
}

/* The rest of the bytes after the line that starts them, and its newline. */
static size_t skip_line(const char *s, size_t len)
{
	size_t n = line_len(s, len);

	return n < len ? n + 1 : n;
}

static size_t trim_newlines(const char *s, size_t len)
{
	while (len && (s[len - 1] == '\n' || s[len - 1] == '\r'))
		len--;
	return len;
}

static int parse_int(const char *s, size_t len, __s64 *out)
{
	return parse_s64(s, len, INT32_MIN, INT32_MAX, out);
}

/*
 * After a status of 0 the instrument library's answer: "return code: <n>"
 * from Java 9 on, the bare number on Java 8, and anything else is the
 * JVM saying why it loaded no agent.
 */
static void parse_load_result(const char *s, size_t len,
			      struct java_attach_reply *r)
{
	size_t prefix = sizeof(return_code) - 1, n;
	const char *num = s;
	__s64 code;

	r->text = s;
	r->text_len = trim_newlines(s, len);
	r->outcome = JAVA_ATTACH_LOAD_FAILED;
	r->code = 0;
	if (len >= prefix && !memcmp(s, return_code, prefix))
		num += prefix;
	n = line_len(num, len - (size_t)(num - s));
	if (parse_int(num, n, &code))
		return;
	r->code = code;
	r->outcome = code ? JAVA_ATTACH_AGENT_FAILED : JAVA_ATTACH_LOADED;
}

int java_attach_reply_parse(const char *buf, size_t len,
			    struct java_attach_reply *r)
{
	size_t status_len = line_len(buf, len), rest;
	__s64 status;

	if (parse_int(buf, status_len, &status))
		return -EPROTO;
	rest = skip_line(buf, len);
	if (!status) {
		parse_load_result(buf + rest, len - rest, r);
		return 0;
	}
	r->outcome = JAVA_ATTACH_REFUSED;
	r->code = status;
	r->text = buf + rest;
	r->text_len = trim_newlines(buf + rest, len - rest);
	return 0;
}

/*
 * A line the answer was cut in holds a value's start for the value: only
 * a line that has its newline counts.
 */
int java_attach_property_parse(const char *buf, size_t len, const char *key,
			       const char **val, size_t *val_len)
{
	size_t key_len = strlen(key), pos, n;
	__s64 status;

	if (parse_int(buf, line_len(buf, len), &status))
		return -EPROTO;
	if (status)
		return -ENOTSUP;
	for (pos = skip_line(buf, len); pos < len; pos += n + 1) {
		n = line_len(buf + pos, len - pos);
		if (n == len - pos)
			break;
		if (n > key_len && !memcmp(buf + pos, key, key_len) && buf[pos + key_len] == '=') {
			*val = buf + pos + key_len + 1;
			*val_len = n - key_len - 1;
			return 0;
		}
	}
	return -ENOENT;
}

/*
 * Where the line of len bytes is key, its colon included, and then its
 * values, those values in *val and *val_len.
 */
static bool status_key(const char *line, size_t len, const char *key,
		       const char **val, size_t *val_len)
{
	size_t key_len = strlen(key);

	if (len < key_len || memcmp(line, key, key_len))
		return false;
	*val = line + key_len;
	*val_len = len - key_len;
	return true;
}

/* The index'th of the blank-separated values, 0 the first, or -EPROTO. */
static int status_field(const char *val, size_t len, size_t index, __u32 *out)
{
	const char *tok;
	size_t tok_len, i = 0;
	__u64 v;

	for_each_token(tok, tok_len, val, len, " \t") {
		if (i++ != index)
			continue;
		if (parse_u64(tok, tok_len, UINT32_MAX, &v))
			return -EPROTO;
		*out = (__u32)v;
		return 0;
	}
	return -EPROTO;
}

/* The last value, which for NSpid is the innermost namespace's ID. */
static int status_last_field(const char *val, size_t len, __u32 *out)
{
	const char *tok, *last = NULL;
	size_t tok_len, last_len = 0;
	__u64 v;

	for_each_token(tok, tok_len, val, len, " \t") {
		last = tok;
		last_len = tok_len;
	}
	if (!last || parse_u64(last, last_len, UINT32_MAX, &v))
		return -EPROTO;
	*out = (__u32)v;
	return 0;
}

static int status_catches(const char *val, size_t len, int sig, bool *out)
{
	const char *tok;
	size_t tok_len;
	__u64 mask;

	for_each_token(tok, tok_len, val, len, " \t") {
		if (parse_x64(tok, tok_len, UINT64_MAX, &mask))
			return -EPROTO;
		*out = mask & (1ull << (sig - 1));
		return 0;
	}
	return -EPROTO;
}

/* A kernel without PID namespaces has no NSpid line: the Tgid is the ID then. */
enum {
	STATUS_UID	= 1u << 0,
	STATUS_GID	= 1u << 1,
	STATUS_TGID	= 1u << 2,
	STATUS_SIGCGT	= 1u << 3,
	STATUS_NEEDED	= (1u << 4) - 1,
	STATUS_NSPID	= 1u << 4,
};

/* A line that is none of the five is another field's, and is passed over. */
static int status_line(const char *line, size_t len, struct java_proc_status *st,
		       __u32 *seen)
{
	const char *val;
	size_t val_len;

	if (status_key(line, len, "Uid:", &val, &val_len)) {
		*seen |= STATUS_UID;
		return status_field(val, val_len, 1, &st->euid);
	}
	if (status_key(line, len, "Gid:", &val, &val_len)) {
		*seen |= STATUS_GID;
		return status_field(val, val_len, 1, &st->egid);
	}
	if (status_key(line, len, "Tgid:", &val, &val_len)) {
		*seen |= STATUS_TGID;
		return status_field(val, val_len, 0, &st->tgid);
	}
	if (status_key(line, len, "NSpid:", &val, &val_len)) {
		*seen |= STATUS_NSPID;
		return status_last_field(val, val_len, &st->nspid);
	}
	if (status_key(line, len, "SigCgt:", &val, &val_len)) {
		*seen |= STATUS_SIGCGT;
		return status_catches(val, val_len, SIGQUIT, &st->catches_quit);
	}
	return 0;
}

int java_proc_status_parse(const char *buf, size_t len,
			   struct java_proc_status *st)
{
	struct java_proc_status out = {};
	const char *line;
	size_t line_len;
	__u32 seen = 0;
	int ret;

	for_each_token(line, line_len, buf, len, "\n") {
		ret = status_line(line, line_len, &out, &seen);
		if (ret)
			return ret;
	}
	if ((seen & STATUS_NEEDED) != STATUS_NEEDED)
		return -EPROTO;
	if (!(seen & STATUS_NSPID))
		out.nspid = out.tgid;
	if (!out.nspid)
		return -EPROTO;
	*st = out;
	return 0;
}

static const char deleted[] = " (deleted)";

/* Whether the path's last component is libjvm.so, of a file since removed or not. */
static bool path_is_libjvm(const char *path, size_t len)
{
	size_t name_at = len, gone = sizeof(deleted) - 1, name_len;
	const char *name;

	while (name_at && path[name_at - 1] != '/')
		name_at--;
	name = path + name_at;
	name_len = len - name_at;

	if (name_len > gone && !memcmp(name + name_len - gone, deleted, gone))
		name_len -= gone;
	return span_equals(name, name_len, "libjvm.so");
}

/*
 * address perms offset dev inode path: the path starts past the blanks
 * after the fifth field and may hold blanks of its own.
 */
bool java_maps_line_is_libjvm(const char *line, size_t len)
{
	size_t pos = 0, start, tok_len, field;
	const char *perms = NULL;

	for (field = 0; field < 5; field++) {
		tok_len = token_next(line, len, " ", &pos, &start);
		if (!tok_len)
			return false;
		if (field == 1) {
			if (tok_len != 4)
				return false;
			perms = line + start;
		}
	}
	while (pos < len && line[pos] == ' ')
		pos++;
	return perms[2] == 'x' && pos < len && path_is_libjvm(line + pos, len - pos);
}
