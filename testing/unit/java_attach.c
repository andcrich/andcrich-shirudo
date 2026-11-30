// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * util/java_attach.c against a process that stands in for a JVM: it maps
 * a file named libjvm.so executable, handles SIGQUIT, and on one opens
 * the listener socket in /tmp that HotSpot would.
 */

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "util/java_attach.h"
#include "unit.h"

#define PAGE		4096
#define REQUEST_NULS	5

enum {
	FAKE_OK,
	FAKE_NO_TRIGGER,
	FAKE_BAD_REQUEST,
	FAKE_FAILED,
	FAKE_NOT_EXECUTABLE	= 'x',
	FAKE_READY		= 'r',
};

#define PROPERTY	"shirudo.agent.unit=0f"
#define NO_PROPERTY	"0\n#Fri Nov 27 10:31:34 UTC 2026\nuser.dir=/\n"

struct fake_jvm {
	bool		maps_libjvm;
	bool		handles_quit;
	/* What it answers a request for its properties. */
	const char	*properties;
	/* What it answers a load, or NULL for a JVM that must not be asked. */
	const char	*answer;
};

#define DIR_TEMPLATE	"/tmp/shirudo-unit-java-attach-XXXXXX"

static char dir[sizeof(DIR_TEMPLATE)];
static char jar[sizeof(dir) + sizeof("/agent.jar")];
static char libjvm[sizeof(dir) + sizeof("/libjvm.so")];

static void make_files(void)
{
	int fd;

	strscpy_literal(dir, DIR_TEMPLATE);
	ASSERT_TRUE(mkdtemp(dir));
	ASSERT_TRUE(strsprintf(jar, sizeof(jar), "%s/agent.jar", dir) > 0);
	ASSERT_TRUE(strsprintf(libjvm, sizeof(libjvm), "%s/libjvm.so", dir) > 0);
	fd = open(jar, O_WRONLY | O_CREAT, 0644);
	ASSERT_TRUE(fd >= 0);
	close(fd);
	fd = open(libjvm, O_RDWR | O_CREAT, 0755);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(ftruncate(fd, PAGE), 0);
	close(fd);
}

static void remove_files(void)
{
	unlink(jar);
	unlink(libjvm);
	rmdir(dir);
}

static void no_handler(int sig)
{
}

static bool map_libjvm(void)
{
	int fd = open(libjvm, O_RDONLY);

	return fd >= 0 && mmap(NULL, PAGE, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0) != MAP_FAILED;
}

static bool request_is_load_of_jar(const char *req, size_t len)
{
	static const char head[] = "1\0load\0instrument\0false";
	size_t jar_len = strlen(jar);

	return len == sizeof(head) + jar_len + sizeof("=1:" PROPERTY) &&
	       !memcmp(req, head, sizeof(head)) && !memcmp(req + sizeof(head), jar, jar_len) &&
	       !memcmp(req + sizeof(head) + jar_len, "=1:" PROPERTY, sizeof("=1:" PROPERTY));
}

static bool request_is_properties(const char *req, size_t len)
{
	static const char want[] = "1\0properties\0\0\0";

	return len == sizeof(want) && !memcmp(req, want, len);
}

/* One client's request read and answered, as HotSpot's listener does: its length. */
static size_t client_serve(int sock, char *req, size_t cap, const char *answer)
{
	size_t len = 0, nuls = 0;
	int client;

	client = accept(sock, NULL, NULL);
	while (client >= 0 && nuls < REQUEST_NULS && len < cap) {
		if (read(client, req + len, 1) != 1)
			break;
		nuls += !req[len++];
	}
	if (client < 0 || write(client, answer, strlen(answer)) != (ssize_t)strlen(answer))
		len = 0;
	close(client);
	return len;
}

/* The properties to the first client, and the load's answer to a second one. */
static int listener_serve(const struct fake_jvm *fake)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	char trigger[64], req[512];
	int sock, ret = FAKE_OK;
	size_t len;

	if (strsprintf(trigger, sizeof(trigger), "/tmp/.attach_pid%d", getpid()) < 0 ||
	    strsprintf(addr.sun_path, sizeof(addr.sun_path), "/tmp/.java_pid%d", getpid()) < 0 ||
	    access(trigger, F_OK))
		return FAKE_NO_TRIGGER;
	sock = socket(AF_UNIX, SOCK_STREAM, 0);
	if (sock < 0 || bind(sock, (struct sockaddr *)&addr, sizeof(addr)) || listen(sock, 1))
		return FAKE_FAILED;
	len = client_serve(sock, req, sizeof(req), fake->properties);
	if (!request_is_properties(req, len))
		ret = FAKE_BAD_REQUEST;
	if (!ret && fake->answer) {
		len = client_serve(sock, req, sizeof(req), fake->answer);
		if (!request_is_load_of_jar(req, len))
			ret = FAKE_BAD_REQUEST;
	}
	unlink(addr.sun_path);
	return ret;
}

static __noreturn void fake_jvm_run(const struct fake_jvm *fake, int ready)
{
	const struct sigaction act = { .sa_handler = no_handler };
	const struct timespec patience = { .tv_sec = 20 };
	char state = FAKE_READY;
	sigset_t quit;

	sigemptyset(&quit);
	sigaddset(&quit, SIGQUIT);
	if (fake->maps_libjvm && !map_libjvm())
		state = FAKE_NOT_EXECUTABLE;
	if (fake->handles_quit && (sigprocmask(SIG_BLOCK, &quit, NULL) ||
				   sigaction(SIGQUIT, &act, NULL)))
		_exit(FAKE_FAILED);
	if (write(ready, &state, 1) != 1 || state != FAKE_READY)
		_exit(FAKE_FAILED);
	if (!fake->handles_quit || sigtimedwait(&quit, NULL, &patience) != SIGQUIT) {
		nanosleep(&patience, NULL);
		_exit(FAKE_OK);
	}
	_exit(listener_serve(fake));
}

static pid_t fake_jvm_start(const struct fake_jvm *fake)
{
	int ready[2];
	char state;
	pid_t pid;

	ASSERT_EQ(pipe(ready), 0);
	pid = fork();
	ASSERT_TRUE(pid >= 0);
	if (!pid) {
		close(ready[0]);
		fake_jvm_run(fake, ready[1]);
	}
	close(ready[1]);
	ASSERT_EQ(read(ready[0], &state, 1), 1);
	close(ready[0]);
	if (state == FAKE_NOT_EXECUTABLE) {
		kill(pid, SIGKILL);
		remove_files();
		unit_skip("/tmp maps no file executable");
	}
	return pid;
}

/*
 * The status the stand-in left with, waited for when it answered and so
 * is leaving, or -1 for one still running, which is ended.
 */
static int fake_jvm_end(pid_t pid, bool leaving)
{
	int status;

	if (waitpid(pid, &status, leaving ? 0 : WNOHANG) == pid)
		return WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status);
	kill(pid, SIGKILL);
	waitpid(pid, &status, 0);
	return -1;
}

struct seen {
	size_t			n;
	struct java_attach_event	ev;
};

static void see(const struct java_attach_event *ev, void *ctx)
{
	struct seen *seen = ctx;

	seen->n++;
	seen->ev = *ev;
}

static struct seen attach(const struct fake_jvm *fake, int *left)
{
	struct seen seen = {};
	bool answered;
	pid_t pid;

	make_files();
	pid = fake_jvm_start(fake);
	EXPECT_EQ(java_attach_pids(&pid, 1, jar, PROPERTY, see, &seen), 0);
	answered = seen.n && seen.ev.result != JAVA_ATTACH_RESULT_NO_LISTENER;
	*left = fake_jvm_end(pid, answered);
	remove_files();
	if (seen.n)
		EXPECT_EQ(seen.ev.pid, pid);
	return seen;
}

static void jvm_loads_the_agent(void)
{
	const struct fake_jvm fake = {
		.maps_libjvm	= true,
		.handles_quit	= true,
		.properties	= NO_PROPERTY,
		.answer		= "0\nreturn code: 0\n",
	};
	struct seen seen;
	int left;

	seen = attach(&fake, &left);
	ASSERT_EQ(seen.n, 1);
	EXPECT_EQ(seen.ev.result, JAVA_ATTACH_RESULT_LOADED);
	EXPECT_EQ(left, FAKE_OK);
}

static void failed_agentmain_is_reported_with_its_code(void)
{
	const struct fake_jvm fake = {
		.maps_libjvm	= true,
		.handles_quit	= true,
		.properties	= NO_PROPERTY,
		.answer		= "0\nreturn code: -1\n",
	};
	struct seen seen;
	int left;

	seen = attach(&fake, &left);
	ASSERT_EQ(seen.n, 1);
	EXPECT_EQ(seen.ev.result, JAVA_ATTACH_RESULT_AGENT_FAILED);
	EXPECT_EQ(seen.ev.code, -1);
	EXPECT_EQ(left, FAKE_OK);
}

static void refusal_is_reported(void)
{
	const struct fake_jvm fake = {
		.maps_libjvm	= true,
		.handles_quit	= true,
		.properties	= NO_PROPERTY,
		.answer		= "100\nDynamic agent loading is not enabled\n",
	};
	struct seen seen;
	int left;

	seen = attach(&fake, &left);
	ASSERT_EQ(seen.n, 1);
	EXPECT_EQ(seen.ev.result, JAVA_ATTACH_RESULT_REFUSED);
	EXPECT_EQ(seen.ev.code, 100);
	EXPECT_EQ(left, FAKE_OK);
}

/* SIGQUIT would end it. */
static void process_that_is_no_jvm_is_left_alone(void)
{
	const struct fake_jvm fake = {};
	struct seen seen;
	int left;

	seen = attach(&fake, &left);
	EXPECT_EQ(seen.n, 0);
	EXPECT_EQ(left, -1);
}

static void jvm_without_a_quit_handler_is_not_signalled(void)
{
	const struct fake_jvm fake = { .maps_libjvm = true };
	struct seen seen;
	int left;

	seen = attach(&fake, &left);
	ASSERT_EQ(seen.n, 1);
	EXPECT_EQ(seen.ev.result, JAVA_ATTACH_RESULT_NO_LISTENER);
	EXPECT_EQ(left, -1);
}

static void jvm_with_the_property_is_not_asked_again(void)
{
	const struct fake_jvm fake = {
		.maps_libjvm	= true,
		.handles_quit	= true,
		.properties	= "0\nuser.dir=/\n" PROPERTY "\n",
	};
	struct seen seen;
	int left;

	seen = attach(&fake, &left);
	ASSERT_EQ(seen.n, 1);
	EXPECT_EQ(seen.ev.result, JAVA_ATTACH_RESULT_PRESENT);
	EXPECT_EQ(left, FAKE_OK);
}

/* It runs the agent of an earlier load, and would run that one's agentmain again. */
static void jvm_with_another_payload_is_not_asked(void)
{
	const struct fake_jvm fake = {
		.maps_libjvm	= true,
		.handles_quit	= true,
		.properties	= "0\nshirudo.agent.unit=0e\n",
	};
	struct seen seen;
	int left;

	seen = attach(&fake, &left);
	ASSERT_EQ(seen.n, 1);
	EXPECT_EQ(seen.ev.result, JAVA_ATTACH_RESULT_OLDER);
	EXPECT_EQ(left, FAKE_OK);
}

/* Properties cut in the agent's line, or refused, say nothing: the JVM is asked. */
static void jvm_whose_properties_say_nothing_is_asked(void)
{
	struct fake_jvm fake = {
		.maps_libjvm	= true,
		.handles_quit	= true,
		.properties	= "0\n" PROPERTY,
		.answer		= "0\nreturn code: 0\n",
	};
	struct seen seen;
	int left;

	seen = attach(&fake, &left);
	ASSERT_EQ(seen.n, 1);
	EXPECT_EQ(seen.ev.result, JAVA_ATTACH_RESULT_LOADED);
	EXPECT_EQ(left, FAKE_OK);
	fake.properties = "101\nunsupported\n";
	seen = attach(&fake, &left);
	ASSERT_EQ(seen.n, 1);
	EXPECT_EQ(seen.ev.result, JAVA_ATTACH_RESULT_LOADED);
	EXPECT_EQ(left, FAKE_OK);
}

static void jar_must_be_there_and_absolute(void)
{
	struct seen seen = {};
	pid_t pid = getpid();

	EXPECT_EQ(java_attach_pids(&pid, 1, "/nonexistent/agent.jar", PROPERTY, see, &seen),
		  -ENOENT);
	EXPECT_EQ(java_attach_pids(&pid, 1, "agent.jar", PROPERTY, see, &seen), -EINVAL);

	EXPECT_EQ(seen.n, 0);
}

static const struct unit_case cases[] = {
	UNIT_CASE(jvm_loads_the_agent),
	UNIT_CASE(failed_agentmain_is_reported_with_its_code),
	UNIT_CASE(refusal_is_reported),
	UNIT_CASE(process_that_is_no_jvm_is_left_alone),
	UNIT_CASE(jvm_without_a_quit_handler_is_not_signalled),
	UNIT_CASE(jvm_with_the_property_is_not_asked_again),
	UNIT_CASE(jvm_with_another_payload_is_not_asked),
	UNIT_CASE(jvm_whose_properties_say_nothing_is_asked),
	UNIT_CASE(jar_must_be_there_and_absolute),
	{}
};

UNIT_SUITE(java_attach, cases);
