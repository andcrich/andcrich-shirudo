// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <arpa/inet.h>
#include <ctype.h>
#include <curl/curl.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include "crypto.h"
#include "hex.h"
#include "io.h"
#include "json.h"
#include "malloc.h"
#include "node_inspector.h"
#include "paths.h"
#include "upatch.h"

#define NODE_INSPECTOR_PORT	9229
#define NODE_INSPECTOR_HOST	"127.0.0.1"
#define NODE_LOOPBACK_HEX	"0100007F"
#define NODE_TCP_COLUMNS	10
#define NODE_TCP_LINE_MAX	512
#define NODE_PROCESS_MAX	(2U * 1024U * 1024U)
#define NODE_RESPONSE_MAX	8192
#define NODE_RPC_MAX		(BASE64_SIZE(UPATCH_FILE_MAX) + 4096U)
#define NODE_WAIT_MS		2000
#define NODE_EVALUATE_MS	5000
#define NODE_RETRY_MS		20
#define NODE_WS_PREFIX		"ws://" NODE_INSPECTOR_HOST ":"
#define NODE_URL_MAX		(sizeof(NODE_WS_PREFIX) + 6 + 36)

struct node_process {
	int	proc;
	int	pidfd;
	int	saved_net;
	int	target_net;
	__u16	port;
};

static __s64 now_ms(void)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now))
		return -errno;
	return (__s64)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int wait_socket(int fd, short events, __s64 until)
{
	struct pollfd p = { .fd = fd, .events = events };
	__s64 now = now_ms();
	int ret;

	if (now < 0)
		return (int)now;
	if (now >= until)
		return -ETIMEDOUT;
	ret = poll(&p, 1, (int)min(until - now, (__s64)INT_MAX));
	return ret > 0 ? 0 : ret == 0 ? -ETIMEDOUT : -errno;
}

static const char *next_arg(const char **position, size_t *left)
{
	const char *arg = *position, *end = memchr(arg, '\0', *left);

	if (!end)
		return NULL;
	*position = end + 1;
	*left -= (size_t)(end + 1 - arg);
	return arg;
}

static bool exact_argv(const __u8 *data, size_t len, __u16 *port)
{
	const char *position = (const char *)data, *arg;
	__u64 value;

	if (!next_arg(&position, &len))
		return false;
	arg = next_arg(&position, &len);
	if (!arg)
		return false;
	if (str_skip_prefix(&arg, "--inspect-port=" NODE_INSPECTOR_HOST ":")) {
		if (parse_u64(arg, strlen(arg), UINT16_MAX, &value) || !value)
			return false;
		*port = (__u16)value;
		arg = next_arg(&position, &len);
	}
	return arg && *arg && *arg != '-';
}

static bool supported_node_options(const __u8 *data, size_t len, __u16 *port)
{
	const char *p = (const char *)data, *end = p + len;

	while (p < end) {
		const char *nul = memchr(p, '\0', (size_t)(end - p));
		const char *value = p;

		if (!nul)
			return false;
		if (str_skip_prefix(&value, "NODE_OPTIONS=") && *value &&
		    strcmp(value, "--require=" NODE_STARTUP_PATH))
			return false;
		p = nul + 1;
	}
	return true;
}

static int check_proc_file(int proc, const char *file,
			   bool (*check)(const __u8 *, size_t, __u16 *), __u16 *port)
{
	size_t len = 0;
	__u8 *data;
	int fd, ret;

	fd = openat(proc, file, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -errno;
	ret = read_stream(fd, NODE_PROCESS_MAX, &data, &len);
	close(fd);
	if (ret)
		return ret;
	ret = check(data, len, port) ? 0 : -EOPNOTSUPP;
	xfree(data, len + 1);
	return ret;
}

/* The initial scope accepts a Node executable launched with a script. */
static int node_process_open(struct node_process *process, pid_t pid)
{
	char path[sizeof("/proc/2147483647")], exe[PATH_MAX];
	const char *name;
	ssize_t used;
	int ret;

	process->pidfd = syscall(SYS_pidfd_open, pid, 0);
	if (process->pidfd < 0)
		return -errno;
	if (strsprintf(path, sizeof(path), "/proc/%d", pid) < 0)
		return -EINVAL;
	process->proc = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (process->proc < 0)
		return -errno;
	used = readlinkat(process->proc, "exe", exe, sizeof(exe) - 1);
	if (used < 0)
		return -errno;
	if (used == sizeof(exe) - 1)
		return -ENAMETOOLONG;
	exe[used] = '\0';
	name = strrchr(exe, '/');
	if (!name || (strcmp(name + 1, "node") && strcmp(name + 1, "nodejs")))
		return -ENOEXEC;
	ret = check_proc_file(process->proc, "cmdline", exact_argv, &process->port);
	if (!ret)
		ret = check_proc_file(process->proc, "environ",
				      supported_node_options, NULL);
	if (ret)
		return ret;
	process->saved_net = open("/proc/thread-self/ns/net", O_RDONLY | O_CLOEXEC);
	if (process->saved_net < 0)
		return -errno;
	process->target_net = openat(process->proc, "ns/net", O_RDONLY | O_CLOEXEC);
	return process->target_net < 0 ? -errno : 0;
}

static int node_process_in_cgroup(const struct node_process *process,
				  const char *cgroup)
{
	size_t len = 0, cgroup_len = strlen(cgroup);
	char *membership;
	int fd, ret;

	fd = openat(process->proc, "cgroup", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -errno;
	ret = read_stream(fd, PATH_MAX + 8, &membership, &len);
	close(fd);
	if (ret)
		return ret;
	ret = len == 3 + cgroup_len + 1 &&
	      !memcmp(membership, "0::", 3) &&
	      !memcmp(membership + 3, cgroup, cgroup_len) &&
	      membership[len - 1] == '\n' ? 0 : -EXDEV;
	xfree(membership, len + 1);
	return ret;
}

static bool node_accepts_debug_signal(int proc)
{
	__u8 mask[sizeof(__u64)];
	size_t capacity = 0;
	char *line = NULL;
	bool caught = false;
	FILE *status;
	int fd;

	fd = openat(proc, "status", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return false;
	status = fdopen(fd, "r");
	if (!status) {
		close(fd);
		return false;
	}
	while (read_text_line(status, &line, &capacity, 4096) > 0) {
		const char *value = line;
		char hex[2 * sizeof(mask) + 1];

		if (!str_skip_prefix(&value, "SigCgt:"))
			continue;
		while (*value == ' ' || *value == '\t')
			value++;
		if (strlen(value) != sizeof(hex) || value[sizeof(hex) - 1] != '\n')
			break;
		memcpy(hex, value, sizeof(hex) - 1);
		hex[sizeof(hex) - 1] = '\0';
		if (!hex_decode(hex, mask, sizeof(mask)))
			caught = mask[sizeof(mask) - 1 - (SIGUSR1 - 1) / 8] &
				 (1U << ((SIGUSR1 - 1) % 8));
		break;
	}
	xfree(line, capacity);
	fclose(status);
	return caught;
}

static void node_process_close(struct node_process *process)
{
	if (process->proc >= 0)
		close(process->proc);
	if (process->pidfd >= 0)
		close(process->pidfd);
	if (process->target_net >= 0)
		close(process->target_net);
	if (process->saved_net >= 0)
		close(process->saved_net);
}

static bool token_equal(const char *p, size_t len, const char *token)
{
	return len == strlen(token) && !memcmp(p, token, len);
}

/*
 * /proc/PID/net/tcp is the namespace's table. The inode from the
 * established tuple must also be open by the selected process.
 */
static int tcp_inode(const char *line, const char *local, const char *remote,
		     const char *state, __u64 *inode)
{
	const char *p = line;
	bool matches = true;
	size_t i;

	for (i = 0; i < NODE_TCP_COLUMNS; i++) {
		const char *start;
		size_t len;

		while (isspace((__u8)*p))
			p++;
		start = p;
		while (*p && !isspace((__u8)*p))
			p++;
		len = (size_t)(p - start);
		if (!len)
			return 0;
		switch (i) {
		case 1:
			matches = token_equal(start, len, local);
			break;
		case 2:
			matches = !remote || token_equal(start, len, remote);
			break;
		case 3:
			matches = token_equal(start, len, state);
			break;
		case 9:
			if (parse_u64(start, len, UINT64_MAX, inode))
				return -EINVAL;
			return *inode ? 1 : 0;
		default:
			break;
		}
		if (!matches)
			return 0;
	}
	return 0;
}

static int owns_socket(int proc, __u64 inode)
{
	char wanted[sizeof("socket:[18446744073709551615]")];
	struct dirent *entry;
	int fd, ret = 0;
	DIR *dir;

	if (strsprintf(wanted, sizeof(wanted), "socket:[%llu]", inode) < 0)
		return -EINVAL;
	fd = openat(proc, "fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -errno;
	dir = fdopendir(fd);
	if (!dir) {
		ret = -errno;
		close(fd);
		return ret;
	}
	for (;;) {
		char link[sizeof(wanted)];
		ssize_t len;

		errno = 0;
		entry = readdir(dir);
		if (!entry) {
			ret = -errno;
			break;
		}
		len = readlinkat(fd, entry->d_name, link, sizeof(link));
		if (len == (ssize_t)(strlen(wanted)) && !memcmp(link, wanted, (size_t)len)) {
			ret = 1;
			break;
		}
	}
	closedir(dir);
	return ret;
}

static int owns_tcp(const struct node_process *process, const char *remote,
		    const char *state)
{
	char local[sizeof(NODE_LOOPBACK_HEX ":FFFF")];
	size_t capacity = 0;
	char *line = NULL;
	int fd, ret = 0;
	FILE *table;

	if (strsprintf(local, sizeof(local), NODE_LOOPBACK_HEX ":%04X",
		       process->port) < 0)
		return -EINVAL;
	fd = openat(process->proc, "net/tcp", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -errno;
	table = fdopen(fd, "r");
	if (!table) {
		ret = -errno;
		close(fd);
		return ret;
	}
	while ((ret = read_text_line(table, &line, &capacity, NODE_TCP_LINE_MAX)) > 0) {
		__u64 inode;

		ret = tcp_inode(line, local, remote, state, &inode);
		if (ret == 1)
			ret = owns_socket(process->proc, inode);
		if (ret)
			break;
	}
	xfree(line, capacity);
	fclose(table);
	return ret;
}

static int prove_peer(void *arg, char *peer, char *local, int port, int source)
{
	const struct node_process *process = arg;
	char remote[sizeof(NODE_LOOPBACK_HEX ":FFFF")];

	if (strcmp(peer, NODE_INSPECTOR_HOST) || strcmp(local, NODE_INSPECTOR_HOST) ||
	    port != process->port || source < 1 || source > UINT16_MAX ||
	    strsprintf(remote, sizeof(remote), NODE_LOOPBACK_HEX ":%04X", source) < 0)
		return CURL_PREREQFUNC_ABORT;
	/* The kernel may have completed connect before the Inspector accepts. */
	for (int retry = 0; retry < 10; retry++) {
		struct timespec delay = { .tv_nsec = NODE_RETRY_MS * 1000000 };
		int ret = owns_tcp(process, remote, "01");

		if (ret)
			return ret == 1 ? CURL_PREREQFUNC_OK : CURL_PREREQFUNC_ABORT;
		nanosleep(&delay, NULL);
	}
	return CURL_PREREQFUNC_ABORT;
}

struct node_reply {
	char	data[NODE_RESPONSE_MAX];
	size_t	len;
};

static size_t read_reply(char *data, size_t size, size_t members, void *arg)
{
	struct node_reply *reply = arg;
	size_t n;

	if (check_mul_overflow(size, members, &n) ||
	    n >= sizeof(reply->data) - reply->len)
		return 0;
	memcpy(reply->data + reply->len, data, n);
	reply->len += n;
	reply->data[reply->len] = '\0';
	return n;
}

static bool valid_url(const char *url, __u16 port)
{
	char prefix[sizeof(NODE_WS_PREFIX) + 6];
	const char *uuid;
	size_t i;
	int len;

	len = strsprintf(prefix, sizeof(prefix), NODE_WS_PREFIX "%u/", port);
	if (len < 0 || strlen(url) != (size_t)len + 36 ||
	    memcmp(url, prefix, (size_t)len))
		return false;
	uuid = url + len;
	for (i = 0; i < 36; i++) {
		if (i == 8 || i == 13 || i == 18 || i == 23) {
			if (uuid[i] != '-')
				return false;
		} else if (!isxdigit((__u8)uuid[i])) {
			return false;
		}
	}
	return true;
}

struct node_targets {
	char			*url;
	const struct json_field	*entry;
	bool			seen;
	__u16			port;
};

static int inspect_target_entry(void *arg)
{
	struct node_targets *targets = arg;

	if (targets->seen || !targets->entry[0].seen || !valid_url(targets->url, targets->port))
		return -EBADMSG;
	targets->seen = true;
	return 0;
}

static int inspect_target(const struct node_reply *reply, char *url, __u16 port)
{
	char json[NODE_RESPONSE_MAX + sizeof("{\"targets\":[]}")];
	struct json_field entry[] = {
		{ "webSocketDebuggerUrl", JSON_T_STRING, url, NODE_URL_MAX, 0, NULL, 0 },
	};
	struct node_targets targets = { .url = url, .entry = entry, .port = port };
	struct json_array values = { inspect_target_entry, &targets };
	struct json_field array[] = {
		{ "targets", JSON_T_ARRAY, &values, 0, 0, entry, ARRAY_SIZE(entry) },
	};
	int len;

	url[0] = '\0';
	len = strsprintf(json, sizeof(json), "{\"targets\":%s}", reply->data);
	if (len < 0)
		return len;
	if (json_parse(json, (size_t)len, array, ARRAY_SIZE(array)) || !targets.seen)
		return -EBADMSG;
	return 0;
}

static int setup_http(CURL *curl, const struct node_process *process,
		      const char *url, bool ws)
{
	if (curl_easy_setopt(curl, CURLOPT_URL, url) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, ws ? "ws" : "http") != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_PROXY, "") != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, (long)NODE_WAIT_MS) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_PREREQFUNCTION, prove_peer) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_PREREQDATA, process) != CURLE_OK)
		return -EOPNOTSUPP;
	return 0;
}

static int inspector_url(const struct node_process *process, char *url)
{
	struct node_reply reply = {};
	char address[sizeof("http://" NODE_INSPECTOR_HOST ":65535/json/list")];
	long response;
	CURL *curl;
	int ret;

	curl = curl_easy_init();
	if (!curl)
		return -ENOMEM;
	ret = strsprintf(address, sizeof(address),
			 "http://" NODE_INSPECTOR_HOST ":%u/json/list", process->port);
	if (ret < 0)
		goto out;
	ret = setup_http(curl, process, address, false);
	if (ret)
		goto out;
	if (curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, read_reply) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &reply) != CURLE_OK ||
	    curl_easy_perform(curl) != CURLE_OK ||
	    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &response) != CURLE_OK ||
	    response != 200) {
		ret = -EPROTO;
		goto out;
	}
	ret = inspect_target(&reply, url, process->port);
out:
	curl_easy_cleanup(curl);
	return ret;
}

static int open_ws(CURL *curl, const struct node_process *process, const char *url)
{
	int ret = setup_http(curl, process, url, true);

	if (ret)
		return ret;
	if (curl_easy_setopt(curl, CURLOPT_CONNECT_ONLY, 2L) != CURLE_OK ||
	    curl_easy_perform(curl) != CURLE_OK)
		return -EPROTO;
	return 0;
}

static int send_rpc(CURL *curl, curl_socket_t fd, const struct json_emit *json,
		    __s64 until)
{
	size_t off = 0;

	while (off < json->len) {
		__u32 flags = CURLWS_TEXT | CURLWS_OFFSET;
		size_t sent = 0;
		CURLcode code;
		int ret;

		if (now_ms() >= until)
			return -ETIMEDOUT;
		code = curl_ws_send(curl, json->buf + off, json->len - off,
				    &sent, off ? 0 : (curl_off_t)json->len, flags);
		if (code != CURLE_OK && code != CURLE_AGAIN)
			return -EIO;
		off += sent;
		if (off < json->len) {
			ret = wait_socket(fd, POLLOUT, until);
			if (ret)
				return ret;
		}
	}
	return 0;
}

static int receive_rpc(CURL *curl, curl_socket_t fd, struct node_reply *reply,
		       __s64 until)
{
	for (;;) {
		const struct curl_ws_frame *frame;
		size_t got = 0;
		CURLcode code;
		int ret;

		if (now_ms() >= until)
			return -ETIMEDOUT;
		code = curl_ws_recv(curl, reply->data + reply->len,
				    sizeof(reply->data) - reply->len - 1, &got, &frame);
		if (code == CURLE_AGAIN) {
			ret = wait_socket(fd, POLLIN, until);
			if (ret)
				return ret;
			continue;
		}
		if (code != CURLE_OK || !frame || (frame->flags & CURLWS_CLOSE))
			return -EIO;
		if (!(frame->flags & CURLWS_TEXT)) {
			if (frame->flags & (CURLWS_PING | CURLWS_PONG))
				continue;
			return -EPROTO;
		}
		reply->len += got;
		reply->data[reply->len] = '\0';
		if (!frame->bytesleft && !(frame->flags & CURLWS_CONT))
			return 0;
		if (reply->len == sizeof(reply->data) - 1 || now_ms() >= until)
			return -E2BIG;
	}
}

static int inspect_result(const struct node_reply *reply, bool *applicable)
{
	char value[32];
	__s64 id = 0;
	struct json_field object[] = {
		{ "value", JSON_T_STRING, value, sizeof(value), 0, NULL, 0 },
	};
	struct json_field result[] = {
		{ "result", JSON_T_OBJECT, NULL, 0, 0, object, ARRAY_SIZE(object) },
	};
	struct json_field fields[] = {
		{ "id", JSON_T_INT, &id, 0, 0, NULL, 0 },
		{ "result", JSON_T_OBJECT, NULL, 0, 0, result, ARRAY_SIZE(result) },
	};

	if (json_parse(reply->data, reply->len, fields, ARRAY_SIZE(fields)) ||
	    id != 1 || !object[0].seen)
		return -EBADMSG;
	if (strcmp(value, "applied") && strcmp(value, "not_applicable"))
		return -EPROTO;
	*applicable = !strcmp(value, "applied");
	return 0;
}

static int evaluate(CURL *curl, const char *expression, bool *applicable)
{
	struct json_emit rpc = { .max = NODE_RPC_MAX };
	struct node_reply reply = {};
	__s64 until = now_ms();
	curl_socket_t fd;
	int ret;

	if (until < 0)
		return (int)until;
	until += NODE_EVALUATE_MS;
	if (curl_easy_getinfo(curl, CURLINFO_ACTIVESOCKET, &fd) != CURLE_OK ||
	    fd == CURL_SOCKET_BAD)
		return -EIO;
	json_obj_open(&rpc);
	json_kv_int(&rpc, "id", 1);
	json_kv_string(&rpc, "method", "Runtime.evaluate");
	json_obj_open_key(&rpc, "params");
	json_kv_string(&rpc, "expression", expression);
	json_kv_bool(&rpc, "returnByValue", true);
	json_obj_close(&rpc);
	json_obj_close(&rpc);
	ret = rpc.err ? rpc.err : send_rpc(curl, fd, &rpc, until);
	xfree(rpc.buf, rpc.cap);
	if (!ret)
		ret = receive_rpc(curl, fd, &reply, until);
	return ret ? ret : inspect_result(&reply, applicable);
}

static int available_port(__u16 port)
{
	const struct sockaddr_in address = {
		.sin_family = AF_INET,
		.sin_port = htons(port),
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	const int reuse = 1;
	int fd, ret;

	fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	ret = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) ||
	      bind(fd, (const struct sockaddr *)&address, sizeof(address)) ? -errno : 0;
	close(fd);
	return ret;
}

static int wait_listener(const struct node_process *process, bool open)
{
	struct timespec delay = { .tv_nsec = NODE_RETRY_MS * 1000000 };
	__s64 until = now_ms();
	int ret;

	if (until < 0)
		return (int)until;
	until += NODE_WAIT_MS;
	do {
		ret = owns_tcp(process, NULL, "0A");
		if (ret == -ENOENT && !open)
			return 0;
		if (ret < 0)
			return ret;
		if (!!ret == open)
			return 0;
		nanosleep(&delay, NULL);
	} while (now_ms() < until);
	return -ETIMEDOUT;
}

static char *script(const struct upatch *u, const char *mode, size_t *cap)
{
	char digest[2 * UPATCH_PAYLOAD_HASH_LEN + 1], name[UPATCH_NAME_MAX + 1];
	static const char template[] =
		"(() => {"
		"const builtin=process.getBuiltinModule?.bind(process);"
		"const inspector=builtin ? builtin('node:inspector') : "
		"process.mainModule?.require('inspector');"
		"if(inspector) setTimeout(() => inspector.close(),150).unref();"
		"if(!builtin) throw Error('unsupported Node.js version');"
		"const key=Symbol.for('shirudo.node.upatches');"
		"const patches=globalThis[key] ? globalThis[key] : (globalThis[key]=new Map());"
		"const id='%s',digest='%s',mode='%s';"
		"const old=patches.get(id);"
		"if(old && old.digest!==digest) throw Error('another payload is active');"
		"const loader=builtin('node:module').createRequire(process.argv[1]);"
		"if(mode==='off'){"
		"if(!old) return 'not_applicable';"
		"old.mod.exports.remove({require:loader});"
		"patches.delete(id);return 'applied';}"
		"const mod=old?.mod ?? {exports:{}};"
		"if(!old) builtin('node:vm').compileFunction(Buffer.from('%s','base64').toString('utf8'),"
		"['require','module','exports'],{filename:id+'.cjs'})(loader,mod,mod.exports);"
		"const result=mod.exports.apply({mode,require:loader});"
		"if(result==='applied') patches.set(id,{digest,mod});"
		"return result;})()";
	const __u8 *module;
	char *encoded, *text;
	size_t size;
	__u32 len;

	upatch_header_name(u, name);
	if (!upatch_name_valid(name))
		return NULL;
	hex_encode(u->hdr.payload_sha256, UPATCH_PAYLOAD_HASH_LEN, digest);
	module = upatch_signed_node(u, &len);
	if (!module)
		return NULL;
	size = BASE64_SIZE(len);
	encoded = xmalloc(size);
	if (!encoded)
		return NULL;
	*cap = sizeof(template) + sizeof(name) + sizeof(digest) + size + 8;
	text = xmalloc(*cap);
	if (text && (base64_encode(module, len, encoded, size) ||
		     strsprintf(text, *cap, template, name, digest, mode, encoded) < 0)) {
		xfree(text, *cap);
		text = NULL;
	}
	xfree(encoded, size);
	return text;
}

static bool supports_ws(void)
{
	const curl_version_info_data *version = curl_version_info(CURLVERSION_NOW);

	for (const char *const *p = version->protocols; p && *p; p++)
		if (!strcmp(*p, "ws"))
			return true;
	return false;
}

int node_inspector_apply(pid_t pid, const struct upatch *u, const char *mode,
			 bool shared_net, const char *cgroup,
			 struct node_attach_result *result)
{
	struct node_process process = {
		.proc = -1,
		.pidfd = -1,
		.saved_net = -1,
		.target_net = -1,
		.port = NODE_INSPECTOR_PORT,
	};
	char url[NODE_URL_MAX], *expression;
	struct stat caller, target;
	bool switched = false, opened = false;
	size_t cap = 0;
	CURL *curl;
	int ret;

	*result = (struct node_attach_result){};
	if ((strcmp(mode, "report") && strcmp(mode, "enforce") &&
	     strcmp(mode, "off")) || !supports_ws())
		return -EOPNOTSUPP;
	expression = script(u, mode, &cap);
	if (!expression)
		return -ENOMEM;
	curl = curl_easy_init();
	if (!curl) {
		xfree(expression, cap);
		return -ENOMEM;
	}
	ret = node_process_open(&process, pid);
	if (ret)
		goto out;
	if (fstat(process.saved_net, &caller) || fstat(process.target_net, &target)) {
		ret = -errno;
		goto out;
	}
	if (caller.st_dev != target.st_dev || caller.st_ino != target.st_ino) {
		if (setns(process.target_net, CLONE_NEWNET)) {
			ret = -errno;
			goto out;
		}
		switched = true;
	} else if (!shared_net) {
		ret = -EPERM;
		goto out;
	}
	ret = available_port(process.port);
	if (!ret && cgroup)
		ret = node_process_in_cgroup(&process, cgroup);
	if (ret)
		goto out;
	if (!node_accepts_debug_signal(process.proc)) {
		ret = -EOPNOTSUPP;
		goto out;
	}
	if (syscall(SYS_pidfd_send_signal, process.pidfd, SIGUSR1, NULL, 0)) {
		ret = -errno;
		goto out;
	}
	result->signaled = true;
	ret = wait_listener(&process, true);
	opened = !ret;
	if (!ret)
		ret = inspector_url(&process, url);
	if (!ret)
		ret = open_ws(curl, &process, url);
	if (!ret)
		ret = evaluate(curl, expression, &result->applicable);
out:
	curl_easy_cleanup(curl);
	if (opened && ret && wait_listener(&process, false) == -ETIMEDOUT) {
		static const char close_script[] =
			"const inspector=(process.getBuiltinModule?.('node:inspector') ?? "
			"process.mainModule?.require('inspector'));"
			"if(inspector) setTimeout(() => inspector.close(),150).unref();"
			"'not_applicable'";
		bool ignored;
		CURL *cleanup = curl_easy_init();

		if (cleanup) {
			if (!inspector_url(&process, url) && !open_ws(cleanup, &process, url))
				evaluate(cleanup, close_script, &ignored);
			curl_easy_cleanup(cleanup);
		}
	}
	if (result->signaled) {
		int close_ret = wait_listener(&process, false);

		result->closed = opened && !close_ret;
		if (!ret)
			ret = close_ret;
	}
	if (switched && setns(process.saved_net, CLONE_NEWNET))
		ret = -ENOTRECOVERABLE;
	node_process_close(&process);
	xfree(expression, cap);
	return ret;
}
