/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_NODE_AGENT_H
#define SHIRUDO_NODE_AGENT_H

#include <shirudo/types.h>

extern const __u8 node_startup_begin[], node_startup_end[];

struct measured_set;

int node_agent_dir_prepare(void);

/* Rebuild the startup view while holding the register lock. */
int node_agents_reconcile(const struct measured_set *set);
int node_agents_reconcile_boot(void);

#endif /* SHIRUDO_NODE_AGENT_H */
