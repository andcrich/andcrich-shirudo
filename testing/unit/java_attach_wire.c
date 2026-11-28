// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

#include "util/java_attach_wire.h"
#include "unit.h"

#define SPAN(s)	(s), sizeof(s) - 1

static void load_request_names_the_jar(void)
{
	static const char want[] = "1\0load\0instrument\0false\0/run/shirudo-java/a.jar";
	char out[128];

	ASSERT_EQ(java_attach_load_request("/run/shirudo-java/a.jar", NULL, out, sizeof(out)),
		  sizeof(want));
	EXPECT_MEMEQ(out, want, sizeof(want));
}

static void load_request_hands_the_agent_its_options(void)
{
	static const char want[] = "1\0load\0instrument\0false\0/a.jar=shirudo.agent.a=00ff";
	char out[128];

	ASSERT_EQ(java_attach_load_request("/a.jar", "shirudo.agent.a=00ff", out, sizeof(out)),
		  sizeof(want));
	EXPECT_MEMEQ(out, want, sizeof(want));
	EXPECT_EQ(java_attach_load_request("/a.jar", "shirudo.agent.a=00ff", out,
					   sizeof(want) - 1), -E2BIG);
}

static void properties_request_is_a_command_without_arguments(void)
{
	static const char want[] = "1\0properties\0\0\0";
	char out[32];

	ASSERT_EQ(java_attach_properties_request(out, sizeof(out)), sizeof(want));
	EXPECT_MEMEQ(out, want, sizeof(want));
	EXPECT_EQ(java_attach_properties_request(out, sizeof(want) - 1), -E2BIG);
}

/* An '=' would start the agent's options, and the JVM resolves no relative path. */
static void load_request_refuses_what_the_jvm_reads_otherwise(void)
{
	char out[128];

	EXPECT_EQ(java_attach_load_request("/a=b.jar", NULL, out, sizeof(out)), -EINVAL);
	EXPECT_EQ(java_attach_load_request("a.jar", NULL, out, sizeof(out)), -EINVAL);
	EXPECT_EQ(java_attach_load_request("/a.jar", NULL, out, 30), -E2BIG);
	EXPECT_EQ(java_attach_load_request("/a.jar", NULL, out, 31), 31);
}

static void agent_loaded_on_java_9_and_8(void)
{
	struct java_attach_reply r;

	ASSERT_EQ(java_attach_reply_parse(SPAN("0\nreturn code: 0\n"), &r), 0);
	EXPECT_EQ(r.outcome, JAVA_ATTACH_LOADED);
	ASSERT_EQ(java_attach_reply_parse(SPAN("0\n0\n"), &r), 0);
	EXPECT_EQ(r.outcome, JAVA_ATTACH_LOADED);
	ASSERT_EQ(java_attach_reply_parse(SPAN("0\nreturn code: 0"), &r), 0);
	EXPECT_EQ(r.outcome, JAVA_ATTACH_LOADED);
}

static void failed_agentmain_returns_its_code(void)
{
	struct java_attach_reply r;

	ASSERT_EQ(java_attach_reply_parse(SPAN("0\nreturn code: -1\n"), &r), 0);
	EXPECT_EQ(r.outcome, JAVA_ATTACH_AGENT_FAILED);
	EXPECT_EQ(r.code, -1);
	ASSERT_EQ(java_attach_reply_parse(SPAN("0\n102\n"), &r), 0);
	EXPECT_EQ(r.outcome, JAVA_ATTACH_AGENT_FAILED);
	EXPECT_EQ(r.code, 102);
}

static void listener_refusal_keeps_its_status_and_text(void)
{
	struct java_attach_reply r;

	ASSERT_EQ(java_attach_reply_parse(SPAN("101\nunsupported version\n"), &r), 0);
	EXPECT_EQ(r.outcome, JAVA_ATTACH_REFUSED);
	EXPECT_EQ(r.code, 101);
	ASSERT_EQ(r.text_len, sizeof("unsupported version") - 1);
	EXPECT_MEMEQ(r.text, "unsupported version", r.text_len);
}

static void text_after_success_is_a_failed_load(void)
{
	static const char answer[] = "0\nFailed to find Agent-Class manifest attribute\n";
	static const char msg[] = "Failed to find Agent-Class manifest attribute";
	struct java_attach_reply r;

	ASSERT_EQ(java_attach_reply_parse(SPAN(answer), &r), 0);
	EXPECT_EQ(r.outcome, JAVA_ATTACH_LOAD_FAILED);
	ASSERT_EQ(r.text_len, sizeof(msg) - 1);
	EXPECT_MEMEQ(r.text, msg, r.text_len);
	ASSERT_EQ(java_attach_reply_parse(SPAN("0\n"), &r), 0);
	EXPECT_EQ(r.outcome, JAVA_ATTACH_LOAD_FAILED);
	EXPECT_EQ(r.text_len, 0);
	ASSERT_EQ(java_attach_reply_parse(SPAN("0\nreturn code: x\n"), &r), 0);
	EXPECT_EQ(r.outcome, JAVA_ATTACH_LOAD_FAILED);
}

static void answer_without_status_is_refused(void)
{
	struct java_attach_reply r;

	EXPECT_EQ(java_attach_reply_parse("", 0, &r), -EPROTO);
	EXPECT_EQ(java_attach_reply_parse(SPAN("\n0\n"), &r), -EPROTO);
	EXPECT_EQ(java_attach_reply_parse(SPAN("ok\n"), &r), -EPROTO);
	EXPECT_EQ(java_attach_reply_parse(SPAN("99999999999\n"), &r), -EPROTO);
	EXPECT_EQ(java_attach_reply_parse(SPAN("0\0\n"), &r), -EPROTO);
}

/* Every cut of an answer parses within its bounds. */
static void truncated_answer_is_read_within_its_bounds(void)
{
	static const char full[] = "0\nreturn code: 0\n";
	struct java_attach_reply r;
	char cut[sizeof(full)];
	size_t len;

	for (len = 0; len < sizeof(full) - 1; len++) {
		memcpy(cut, full, len);
		if (!java_attach_reply_parse(cut, len, &r))
			EXPECT_TRUE(r.text + r.text_len <= cut + len);
	}
}

#define PROPERTIES	"0\n#Fri Nov 27 10:31:34 UTC 2026\nfile.encoding=UTF-8\n" \
			"shirudo.agent.a=00ff\nshirudo.agent.empty=\nuser.dir=/\n"

static int property(const char *answer, size_t len, const char *key, const char **val,
		    size_t *val_len)
{
	return java_attach_property_parse(answer, len, key, val, val_len);
}

static void property_is_found_by_its_whole_key(void)
{
	const char *val;
	size_t len;

	ASSERT_EQ(property(SPAN(PROPERTIES), "shirudo.agent.a", &val, &len), 0);
	ASSERT_EQ(len, 4);
	EXPECT_MEMEQ(val, "00ff", 4);
	ASSERT_EQ(property(SPAN(PROPERTIES), "shirudo.agent.empty", &val, &len), 0);
	EXPECT_EQ(len, 0);
	EXPECT_EQ(property(SPAN(PROPERTIES), "shirudo.agent", &val, &len), -ENOENT);
	EXPECT_EQ(property(SPAN(PROPERTIES), "agent.a", &val, &len), -ENOENT);
	EXPECT_EQ(property(SPAN(PROPERTIES), "shirudo.agent.b", &val, &len), -ENOENT);
	EXPECT_EQ(property(SPAN("0\n"), "shirudo.agent.a", &val, &len), -ENOENT);
}

/* The start of a value must not stand for the value. */
static void property_on_a_cut_line_is_not_found(void)
{
	static const char cut[] = "0\nshirudo.agent.a=00";
	const char *val;
	size_t len;

	EXPECT_EQ(property(SPAN(cut), "shirudo.agent.a", &val, &len), -ENOENT);
	ASSERT_EQ(property(SPAN("0\nshirudo.agent.a=00\n"), "shirudo.agent.a", &val, &len), 0);
	EXPECT_EQ(len, 2);
}

static void properties_refused_or_without_status_have_none(void)
{
	const char *val;
	size_t len;

	EXPECT_EQ(property(SPAN("101\nshirudo.agent.a=00ff\n"), "shirudo.agent.a", &val, &len),
		  -ENOTSUP);
	EXPECT_EQ(property(SPAN("shirudo.agent.a=00ff\n"), "shirudo.agent.a", &val, &len),
		  -EPROTO);
	EXPECT_EQ(property("", 0, "shirudo.agent.a", &val, &len), -EPROTO);
}

static const char status_host[] =
	"Name:\tjava\n"
	"Tgid:\t4242\n"
	"Uid:\t1000\t1001\t1000\t1001\n"
	"Gid:\t100\t101\t100\t101\n"
	"NSpid:\t4242\n"
	"SigCgt:\t0000000181005ccf\n";

static const char status_container[] =
	"Tgid:\t4242\n"
	"Uid:\t0\t0\t0\t0\n"
	"Gid:\t0\t0\t0\t0\n"
	"NSpid:\t4242\t7\n"
	"SigCgt:\t0000000000000000\n";

static void status_gives_effective_ids_and_innermost_pid(void)
{
	struct java_proc_status st;

	ASSERT_EQ(java_proc_status_parse(SPAN(status_host), &st), 0);
	EXPECT_EQ(st.euid, 1001);
	EXPECT_EQ(st.egid, 101);
	EXPECT_EQ(st.nspid, 4242);
	EXPECT_TRUE(st.catches_quit);
	ASSERT_EQ(java_proc_status_parse(SPAN(status_container), &st), 0);
	EXPECT_EQ(st.nspid, 7);
	EXPECT_FALSE(st.catches_quit);
}

/* A kernel without PID namespaces writes no NSpid line. */
static void status_without_nspid_takes_the_tgid(void)
{
	static const char status[] = "Tgid:\t99\nUid:\t0\t0\nGid:\t0\t0\nSigCgt:\t4\n";
	struct java_proc_status st;

	ASSERT_EQ(java_proc_status_parse(SPAN(status), &st), 0);
	EXPECT_EQ(st.nspid, 99);
	EXPECT_TRUE(st.catches_quit);
}

static void status_without_a_field_is_refused(void)
{
	static const char no_sigcgt[] = "Tgid:\t1\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n";
	static const char no_tgid[] = "Uid:\t0\t0\nGid:\t0\t0\nNSpid:\t1\nSigCgt:\t0\n";
	static const char bad_uid[] = "Tgid:\t1\nUid:\t0\nGid:\t0\t0\t0\t0\nSigCgt:\t0\n";
	static const char bad_mask[] = "Tgid:\t1\nUid:\t0\t0\nGid:\t0\t0\nSigCgt:\tzz\n";
	static const char bad_nspid[] = "Tgid:\t1\nUid:\t0\t0\nGid:\t0\t0\nNSpid:\tx\nSigCgt:\t0\n";
	struct java_proc_status st;

	EXPECT_EQ(java_proc_status_parse(SPAN(no_sigcgt), &st), -EPROTO);
	EXPECT_EQ(java_proc_status_parse(SPAN(bad_uid), &st), -EPROTO);
	EXPECT_EQ(java_proc_status_parse(SPAN(bad_mask), &st), -EPROTO);
	EXPECT_EQ(java_proc_status_parse(SPAN(no_tgid), &st), -EPROTO);
	EXPECT_EQ(java_proc_status_parse(SPAN(bad_nspid), &st), -EPROTO);
	EXPECT_EQ(java_proc_status_parse("", 0, &st), -EPROTO);
}

#define MAPPING(perms, tail)	"7f0000000000-7f0000100000 " perms " 00000000 fd:01 1234" tail

static bool is_libjvm(const char *line)
{
	return java_maps_line_is_libjvm(line, strlen(line));
}

static void maps_finds_an_executable_libjvm(void)
{
	EXPECT_TRUE(is_libjvm(MAPPING("r-xp", "     /usr/lib/jvm/java-21/lib/server/libjvm.so")));
	EXPECT_TRUE(is_libjvm(MAPPING("r-xp", " /opt/my jdk/lib/server/libjvm.so (deleted)")));
}

static void maps_leaves_out_what_is_no_jvm(void)
{
	EXPECT_FALSE(is_libjvm(MAPPING("r--p", " /lib/server/libjvm.so")));
	EXPECT_FALSE(is_libjvm(MAPPING("r-xp", " /lib/libjvm.so.1")));
	EXPECT_FALSE(is_libjvm(MAPPING("r-xp", " /lib/notlibjvm.so")));
	EXPECT_FALSE(is_libjvm("7f0000000000-7f0000100000 r-xp 00000000 00:00 0"));
	EXPECT_FALSE(is_libjvm("7f0000000000-7f0000100000 r-xp"));
	EXPECT_FALSE(is_libjvm(""));
}

static const struct unit_case cases[] = {
	UNIT_CASE(load_request_names_the_jar),
	UNIT_CASE(load_request_hands_the_agent_its_options),
	UNIT_CASE(properties_request_is_a_command_without_arguments),
	UNIT_CASE(load_request_refuses_what_the_jvm_reads_otherwise),
	UNIT_CASE(agent_loaded_on_java_9_and_8),
	UNIT_CASE(failed_agentmain_returns_its_code),
	UNIT_CASE(listener_refusal_keeps_its_status_and_text),
	UNIT_CASE(text_after_success_is_a_failed_load),
	UNIT_CASE(answer_without_status_is_refused),
	UNIT_CASE(truncated_answer_is_read_within_its_bounds),
	UNIT_CASE(property_is_found_by_its_whole_key),
	UNIT_CASE(property_on_a_cut_line_is_not_found),
	UNIT_CASE(properties_refused_or_without_status_have_none),
	UNIT_CASE(status_gives_effective_ids_and_innermost_pid),
	UNIT_CASE(status_without_nspid_takes_the_tgid),
	UNIT_CASE(status_without_a_field_is_refused),
	UNIT_CASE(maps_finds_an_executable_libjvm),
	UNIT_CASE(maps_leaves_out_what_is_no_jvm),
	{}
};

UNIT_SUITE(java_attach_wire, cases);
