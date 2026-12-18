/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_NODE_INSPECTOR_H
#define SHIRUDO_NODE_INSPECTOR_H

#include <stdbool.h>
#include <sys/types.h>

struct upatch;

struct node_attach_result {
	bool	signaled;
	bool	closed;
	bool	applicable;
};

/*
 * The caller verified u and holds the register lock. One target is
 * contacted in its network namespace. The operation has no subprocess.
 */
int node_inspector_apply(pid_t pid, const struct upatch *u, const char *mode,
			 bool shared_net, const char *cgroup,
			 struct node_attach_result *result);

#endif /* SHIRUDO_NODE_INSPECTOR_H */
