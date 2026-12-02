// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

/*
 * A program for a program image of the test VM: what its task may do
 * with the device-mapper permission, and where its code may come from.
 * Each probe prints the errno it met, 0 for none.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/dm-ioctl.h>

#include "../../include/shirudo/misc.h"

#define PROBE_DEVICE "shirudo-permission-probe"

static int dm_request(int fd, __u64 request)
{
	struct dm_ioctl io = {
		.version = { DM_VERSION_MAJOR, 0, 0 },
		.data_size = sizeof(io),
	};

	memcpy(io.name, PROBE_DEVICE, sizeof(PROBE_DEVICE));
	return ioctl(fd, request, &io) ? -errno : 0;
}

/* A mapping without a table, made and removed: the guard sees both calls. */
static int probe_dm(void)
{
	int fd, ret;

	fd = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	ret = dm_request(fd, DM_DEV_CREATE);
	if (!ret)
		ret = dm_request(fd, DM_DEV_REMOVE);
	close(fd);
	return ret;
}

/* An executable mapping of path, or of no file. */
static int probe_map(const char *path)
{
	int fd = -1, ret = 0;
	void *code;

	if (path) {
		fd = open(path, O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			return -errno;
	}
	code = mmap(NULL, 4096, PROT_READ | PROT_EXEC,
		    MAP_PRIVATE | (path ? 0 : MAP_ANONYMOUS), fd, 0);
	if (code == MAP_FAILED)
		ret = -errno;
	else
		munmap(code, 4096);
	if (fd >= 0)
		close(fd);
	return ret;
}

int main(int argc, char **argv)
{
	const char *command = argc > 1 ? argv[1] : "";
	pid_t child;
	int status;

	if (!strcmp(command, "dm")) {
		printf("dm=%d\n", -probe_dm());
	} else if (!strcmp(command, "fork-dm")) {
		child = fork();
		if (child < 0)
			return 1;
		if (!child) {
			printf("dm=%d\n", -probe_dm());
			return 0;
		}
		if (waitpid(child, &status, 0) != child)
			return 1;
	} else if (!strcmp(command, "map") && argc == 3) {
		printf("map=%d\n", -probe_map(argv[2]));
	} else if (!strcmp(command, "map-anonymous")) {
		printf("map=%d\n", -probe_map(NULL));
	} else if (!strcmp(command, "exec") && argc > 2) {
		execv(argv[2], argv + 2);
		printf("exec=%d\n", errno);
		return 1;
	} else if (!strcmp(command, "wait")) {
		printf("pid=%d\n", getpid());
		fflush(stdout);
		pause();
	} else {
		return 2;
	}
	return 0;
}
