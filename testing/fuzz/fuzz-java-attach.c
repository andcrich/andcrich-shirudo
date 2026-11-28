// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * A HotSpot attach listener's answer to an agent load, and the status
 * and memory map lines of the process it came from, all of which the
 * JVM's user controls.
 */

#include <stdlib.h>
#include <string.h>

#include "fuzz.h"
#include "java_attach_wire.h"

#include <shirudo/string.h>

static void check_reply(const char *data, size_t size)
{
	struct java_attach_reply r;

	if (java_attach_reply_parse(data, size, &r))
		return;
	if (r.text < data || r.text_len > size ||
	    (size_t)(r.text - data) > size - r.text_len)
		abort();
	if (r.outcome == JAVA_ATTACH_LOADED && r.code)
		abort();
	if ((r.outcome == JAVA_ATTACH_REFUSED || r.outcome == JAVA_ATTACH_AGENT_FAILED) &&
	    !r.code)
		abort();
}

/* A value found is a whole line's: after "key=" and up to a newline, inside the input. */
static void check_property(const char *data, size_t size)
{
	static const char key[] = "shirudo.agent.a";
	size_t key_len = sizeof(key) - 1, len;
	const char *val;

	if (java_attach_property_parse(data, size, key, &val, &len))
		return;
	if (val < data + key_len + 1 || len >= size || (size_t)(val - data) >= size - len)
		abort();
	if (val[len] != '\n' || val[-1] != '=' || memcmp(val - 1 - key_len, key, key_len) ||
	    memchr(val, '\n', len))
		abort();
}

static void check_maps(const char *data, size_t size)
{
	const char *line;
	size_t len;

	for_each_token(line, len, data, size, "\n") {
		if (java_maps_line_is_libjvm(line, len) &&
		    !span_find(line, len, "libjvm.so"))
			abort();
	}
}

/*
 * What parses points only into the input, a load that succeeded has no
 * code and a failure has one, a property's value is a whole line's, a
 * status names a PID, and a map line taken for a JVM's names libjvm.so.
 */
int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	const char *text = (const char *)data;
	struct java_proc_status st;

	check_reply(text, size);
	check_property(text, size);
	if (!java_proc_status_parse(text, size, &st) && !st.nspid)
		abort();
	check_maps(text, size);
	return 0;
}
