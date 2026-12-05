// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What a root task without runtime authority can do with bpf() in shared
 * enforcement, through the raw syscall; each command prints "ok", "fd" or
 * "errno=<n>". "own <pin>" creates, writes and pins a map and loads a
 * socket filter, both named shirudo_probe; "load lsm|fmodret|fentry|
 * override" loads such a program, "override" a kprobe program that calls
 * bpf_override_return(); "pin <path>" pins a new map there; "token"
 * creates a BPF token in a user namespace from a bpffs root delegates
 * everything to, then a map and an LSM program with it, one line each;
 * "kernel-get own|<map-id>" has a syscall program open a map by id from
 * inside the kernel; "link-get own|<link-id>" opens a link by id, "own"
 * one of a raw tracepoint it attaches; "objects" prints "map|prog <id>
 * <name|errno=<n>>" for every id, then "link <id> <prog-id|errno=<n>>".
 * No libbpf.
 */

#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include <linux/bpf.h>
#include <linux/mount.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

/* shirudo's own objects are told apart by record, never by name. */
#define OWN_NAME "shirudo_probe"

static int sys_bpf(int cmd, union bpf_attr *attr)
{
	return syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}

static int fail(const char *step)
{
	printf("%s errno=%d\n", step, errno);
	return 1;
}

static int report(int fd)
{
	if (fd < 0) {
		printf("errno=%d\n", errno);
		return 1;
	}
	printf("ok\n");
	return 0;
}

static const struct bpf_insn return_zero[] = {
	{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0 },
	{ .code = BPF_JMP | BPF_EXIT },
};

/* bpf_override_return(ctx, 0): the probed function returns 0 unrun. */
static const struct bpf_insn override_zero[] = {
	{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_2 },
	{ .code = BPF_JMP | BPF_CALL, .imm = BPF_FUNC_override_return },
	{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0 },
	{ .code = BPF_JMP | BPF_EXIT },
};

/* bpf_sys_bpf(BPF_MAP_GET_FD_BY_ID) for the map id at the start of ctx. */
static const struct bpf_insn get_fd_by_id[] = {
	{ .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_6,
	  .src_reg = BPF_REG_1 },
	{ .code = BPF_ST | BPF_MEM | BPF_DW, .dst_reg = BPF_REG_10,
	  .off = -16 },
	{ .code = BPF_ST | BPF_MEM | BPF_DW, .dst_reg = BPF_REG_10,
	  .off = -8 },
	{ .code = BPF_LDX | BPF_MEM | BPF_W, .dst_reg = BPF_REG_7,
	  .src_reg = BPF_REG_6 },
	{ .code = BPF_STX | BPF_MEM | BPF_W, .dst_reg = BPF_REG_10,
	  .src_reg = BPF_REG_7, .off = -16 },
	{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_1,
	  .imm = BPF_MAP_GET_FD_BY_ID },
	{ .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = BPF_REG_2,
	  .src_reg = BPF_REG_10 },
	{ .code = BPF_ALU64 | BPF_ADD | BPF_K, .dst_reg = BPF_REG_2,
	  .imm = -16 },
	{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_3,
	  .imm = 16 },
	{ .code = BPF_JMP | BPF_CALL, .imm = BPF_FUNC_sys_bpf },
	{ .code = BPF_JMP | BPF_EXIT },
};

static int load_token(__u32 type, __u32 attach_type, __u32 btf_id,
		      __u32 flags, const struct bpf_insn *insns, __u32 count,
		      int token)
{
	union bpf_attr attr = {};

	if (token >= 0) {
		flags |= BPF_F_TOKEN_FD;
		attr.prog_token_fd = token;
	}
	attr.prog_type = type;
	attr.expected_attach_type = attach_type;
	attr.attach_btf_id = btf_id;
	attr.prog_flags = flags;
	attr.insns = ptr_to_u64(insns);
	attr.insn_cnt = count;
	attr.license = ptr_to_u64("GPL");
	strscpy_literal(attr.prog_name, OWN_NAME);
	return sys_bpf(BPF_PROG_LOAD, &attr);
}

static int load_insns(__u32 type, __u32 attach_type, __u32 btf_id,
		      __u32 flags, const struct bpf_insn *insns, __u32 count)
{
	return load_token(type, attach_type, btf_id, flags, insns, count, -1);
}

static int load(__u32 type, __u32 attach_type, __u32 btf_id)
{
	return load_insns(type, attach_type, btf_id, 0, return_zero,
			  ARRAY_SIZE(return_zero));
}

static int map_create_token(int token)
{
	union bpf_attr attr = {};

	if (token >= 0) {
		attr.map_flags = BPF_F_TOKEN_FD;
		attr.map_token_fd = token;
	}
	attr.map_type = BPF_MAP_TYPE_ARRAY;
	attr.key_size = sizeof(__u32);
	attr.value_size = sizeof(__u64);
	attr.max_entries = 1;
	strscpy_literal(attr.map_name, OWN_NAME);
	return sys_bpf(BPF_MAP_CREATE, &attr);
}

static int map_create(void)
{
	return map_create_token(-1);
}

static int pin(int fd, const char *path)
{
	union bpf_attr attr = {};

	attr.pathname = ptr_to_u64(path);
	attr.bpf_fd = fd;
	return sys_bpf(BPF_OBJ_PIN, &attr);
}

static int own(const char *path)
{
	union bpf_attr attr = {};
	__u64 value = 7;
	__u32 key = 0;
	int map, got;

	map = map_create();
	if (map < 0)
		return fail("map_create");
	attr.map_fd = map;
	attr.key = ptr_to_u64(&key);
	attr.value = ptr_to_u64(&value);
	if (sys_bpf(BPF_MAP_UPDATE_ELEM, &attr))
		return fail("map_update");
	if (load(BPF_PROG_TYPE_SOCKET_FILTER, 0, 0) < 0)
		return fail("prog_load");
	if (pin(map, path))
		return fail("obj_pin");
	memset(&attr, 0, sizeof(attr));
	attr.pathname = ptr_to_u64(path);
	got = sys_bpf(BPF_OBJ_GET, &attr);
	unlink(path);
	if (got < 0)
		return fail("obj_get");
	printf("ok\n");
	return 0;
}

/* shirudo refuses the type before the verifier resolves the bogus id. */
static int load_kind(const char *kind)
{
	if (!strcmp(kind, "lsm"))
		return report(load(BPF_PROG_TYPE_LSM, BPF_LSM_MAC, 1));
	if (!strcmp(kind, "fmodret"))
		return report(load(BPF_PROG_TYPE_TRACING, BPF_MODIFY_RETURN, 1));
	if (!strcmp(kind, "fentry"))
		return report(load(BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY, 1));
	if (!strcmp(kind, "override"))
		return report(load_insns(BPF_PROG_TYPE_KPROBE, 0, 0, 0,
					 override_zero,
					 ARRAY_SIZE(override_zero)));
	return 2;
}

static int write_text(const char *path, const char *text)
{
	size_t len = strlen(text);
	int fd, ret;

	fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	ret = write(fd, text, len) == (ssize_t)len ? 0 : -1;
	close(fd);
	return ret;
}

/* Root inside, as the root outside that it is. */
static int enter_userns(void)
{
	if (unshare(CLONE_NEWUSER | CLONE_NEWNS) ||
	    write_text("/proc/self/setgroups", "deny") ||
	    write_text("/proc/self/uid_map", "0 0 1") ||
	    write_text("/proc/self/gid_map", "0 0 1"))
		return -1;
	return 0;
}

/*
 * The child's side: a bpffs owned by its user namespace, whose
 * delegation the parent sets and whose superblock it creates, as only a
 * task privileged outside may.
 */
static int token_child(int to_parent, int from_parent)
{
	union bpf_attr attr = {};
	int fs, mnt, root, token;
	char go;

	if (enter_userns())
		return fail("userns");
	fs = syscall(__NR_fsopen, "bpf", 0);
	if (fs < 0)
		return fail("fsopen");
	if (write(to_parent, &fs, sizeof(fs)) != sizeof(fs) ||
	    read(from_parent, &go, 1) != 1)
		return fail("handoff");
	/* fsmount() gives an O_PATH descriptor, which a token cannot take. */
	mnt = syscall(__NR_fsmount, fs, 0, 0);
	if (mnt < 0)
		return fail("fsmount");
	root = openat(mnt, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (root < 0)
		return fail("open_root");
	attr.token_create.bpffs_fd = root;
	token = sys_bpf(BPF_TOKEN_CREATE, &attr);
	if (token < 0)
		return fail("token");
	printf("token fd\n");
	printf("map ");
	report(map_create_token(token));
	printf("lsm ");
	report(load_token(BPF_PROG_TYPE_LSM, BPF_LSM_MAC, 1, 0, return_zero,
			  ARRAY_SIZE(return_zero), token));
	return 0;
}

static int delegate_all(pid_t child, int child_fs)
{
	static const char *const options[] = {
		"delegate_cmds", "delegate_maps", "delegate_progs",
		"delegate_attachs",
	};
	int pidfd, fs, ret = 0;
	size_t i;

	pidfd = syscall(__NR_pidfd_open, child, 0);
	if (pidfd < 0)
		return -1;
	fs = syscall(__NR_pidfd_getfd, pidfd, child_fs, 0);
	close(pidfd);
	if (fs < 0)
		return -1;
	for (i = 0; i < ARRAY_SIZE(options) && !ret; i++)
		ret = syscall(__NR_fsconfig, fs, FSCONFIG_SET_STRING,
			      options[i], "any", 0);
	if (!ret)
		ret = syscall(__NR_fsconfig, fs, FSCONFIG_CMD_CREATE, NULL,
			      NULL, 0);
	close(fs);
	return ret;
}

static int token(void)
{
	int to_parent[2], from_parent[2], child_fs, status;
	pid_t child;

	if (pipe(to_parent) || pipe(from_parent))
		return fail("pipe");
	fflush(stdout);
	child = fork();
	if (child < 0)
		return fail("fork");
	if (!child) {
		close(to_parent[0]);
		close(from_parent[1]);
		status = token_child(to_parent[1], from_parent[0]);
		fflush(stdout);
		_exit(status);
	}
	close(to_parent[1]);
	close(from_parent[0]);
	if (read(to_parent[0], &child_fs, sizeof(child_fs)) !=
	    sizeof(child_fs) || delegate_all(child, child_fs) ||
	    write(from_parent[1], "", 1) != 1) {
		kill(child, SIGKILL);
		waitpid(child, NULL, 0);
		return fail("delegate");
	}
	if (waitpid(child, &status, 0) < 0)
		return fail("waitpid");
	return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

static int pin_new(const char *path)
{
	int map = map_create();

	if (map < 0)
		return fail("map_create");
	if (pin(map, path))
		return report(-1);
	unlink(path);
	return report(0);
}

static int map_id(int fd, __u32 *id)
{
	struct bpf_map_info info = {};
	union bpf_attr attr = {};

	attr.info.bpf_fd = fd;
	attr.info.info_len = sizeof(info);
	attr.info.info = ptr_to_u64(&info);
	if (sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &attr))
		return -1;
	*id = info.id;
	return 0;
}

static int parse_id(const char *text, __u32 *id)
{
	__u64 given;

	if (parse_u64(text, strlen(text), ~0U, &given))
		return -1;
	*id = given;
	return 0;
}

static int target_id(const char *which, __u32 *id)
{
	int map;

	if (strcmp(which, "own"))
		return parse_id(which, id);
	map = map_create();
	if (map < 0)
		return -1;
	return map_id(map, id);
}

static int kernel_get(const char *which)
{
	union bpf_attr attr = {};
	__u32 id;
	__s32 ret;
	int prog;

	if (target_id(which, &id))
		return fail("target_id");
	prog = load_insns(BPF_PROG_TYPE_SYSCALL, 0, 0, BPF_F_SLEEPABLE,
			  get_fd_by_id, ARRAY_SIZE(get_fd_by_id));
	if (prog < 0)
		return fail("syscall_load");
	attr.test.prog_fd = prog;
	attr.test.ctx_in = ptr_to_u64(&id);
	attr.test.ctx_size_in = sizeof(id);
	if (sys_bpf(BPF_PROG_TEST_RUN, &attr))
		return fail("test_run");
	ret = (__s32)attr.test.retval;
	if (ret < 0) {
		printf("errno=%d\n", -ret);
		return 1;
	}
	printf("fd\n");
	return 0;
}

static int link_own(void)
{
	union bpf_attr attr = {};
	int prog;

	prog = load(BPF_PROG_TYPE_RAW_TRACEPOINT, 0, 0);
	if (prog < 0)
		return -1;
	attr.raw_tracepoint.name = ptr_to_u64("sched_process_exec");
	attr.raw_tracepoint.prog_fd = prog;
	return sys_bpf(BPF_RAW_TRACEPOINT_OPEN, &attr);
}

static int link_info(int fd, struct bpf_link_info *info)
{
	union bpf_attr attr = {};

	attr.info.bpf_fd = fd;
	attr.info.info_len = sizeof(*info);
	attr.info.info = ptr_to_u64(info);
	return sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &attr);
}

static int link_target_id(const char *which, __u32 *id)
{
	struct bpf_link_info info = {};
	int link;

	if (strcmp(which, "own"))
		return parse_id(which, id);
	link = link_own();
	if (link < 0 || link_info(link, &info))
		return -1;
	*id = info.id;
	return 0;
}

static int link_get(const char *which)
{
	union bpf_attr attr = {};
	__u32 id;

	if (link_target_id(which, &id))
		return fail("link_target_id");
	attr.link_id = id;
	if (sys_bpf(BPF_LINK_GET_FD_BY_ID, &attr) < 0)
		return report(-1);
	printf("fd\n");
	return 0;
}

static void object_name(int fd, bool is_map, char name[BPF_OBJ_NAME_LEN])
{
	struct bpf_prog_info prog = {};
	struct bpf_map_info map = {};
	union bpf_attr attr = {};

	attr.info.bpf_fd = fd;
	attr.info.info_len = is_map ? sizeof(map) : sizeof(prog);
	attr.info.info = is_map ? ptr_to_u64(&map) : ptr_to_u64(&prog);
	name[0] = 0;
	if (sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &attr))
		return;
	memcpy(name, is_map ? map.name : prog.name, BPF_OBJ_NAME_LEN);
	name[BPF_OBJ_NAME_LEN - 1] = 0;
}

static void walk(bool is_map)
{
	const char *kind = is_map ? "map" : "prog";
	char name[BPF_OBJ_NAME_LEN];
	union bpf_attr attr = {};
	__u32 id = 0;
	int fd;

	for (;;) {
		memset(&attr, 0, sizeof(attr));
		attr.start_id = id;
		if (sys_bpf(is_map ? BPF_MAP_GET_NEXT_ID : BPF_PROG_GET_NEXT_ID,
			    &attr))
			return;
		id = attr.next_id;
		memset(&attr, 0, sizeof(attr));
		if (is_map)
			attr.map_id = id;
		else
			attr.prog_id = id;
		fd = sys_bpf(is_map ? BPF_MAP_GET_FD_BY_ID :
				      BPF_PROG_GET_FD_BY_ID, &attr);
		if (fd < 0) {
			printf("%s %u errno=%d\n", kind, id, errno);
			continue;
		}
		object_name(fd, is_map, name);
		printf("%s %u %s\n", kind, id, name[0] ? name : "-");
		close(fd);
	}
}

static void walk_links(void)
{
	struct bpf_link_info info;
	union bpf_attr attr = {};
	__u32 id = 0;
	int fd;

	for (;;) {
		memset(&attr, 0, sizeof(attr));
		attr.start_id = id;
		if (sys_bpf(BPF_LINK_GET_NEXT_ID, &attr))
			return;
		id = attr.next_id;
		memset(&attr, 0, sizeof(attr));
		attr.link_id = id;
		fd = sys_bpf(BPF_LINK_GET_FD_BY_ID, &attr);
		if (fd < 0) {
			printf("link %u errno=%d\n", id, errno);
			continue;
		}
		memset(&info, 0, sizeof(info));
		if (link_info(fd, &info))
			printf("link %u -\n", id);
		else
			printf("link %u %u\n", id, info.prog_id);
		close(fd);
	}
}

int main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "own"))
		return own(argv[2]);
	if (argc == 3 && !strcmp(argv[1], "load"))
		return load_kind(argv[2]);
	if (argc == 3 && !strcmp(argv[1], "pin"))
		return pin_new(argv[2]);
	if (argc == 3 && !strcmp(argv[1], "kernel-get"))
		return kernel_get(argv[2]);
	if (argc == 3 && !strcmp(argv[1], "link-get"))
		return link_get(argv[2]);
	if (argc == 2 && !strcmp(argv[1], "token"))
		return token();
	if (argc == 2 && !strcmp(argv[1], "objects")) {
		walk(true);
		walk(false);
		walk_links();
		return 0;
	}
	fprintf(stderr,
		"usage: %s own <pin> | load lsm|fmodret|fentry|override | pin <path> | token | kernel-get own|<map-id> | link-get own|<link-id> | objects\n",
		argv[0]);
	return 2;
}
