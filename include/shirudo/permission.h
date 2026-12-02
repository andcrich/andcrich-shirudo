/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The permissions a labelled program on a program image can hold. One
 * bit each in the program's security.bpf.shirudo.allow label, in the
 * allow mask of its image and in the mark of the task that runs it.
 */

#ifndef SHIRUDO_PERMISSION_H
#define SHIRUDO_PERMISSION_H

/* The device-mapper control calls that change a device. */
#define PERMISSION_DEVICE_MAPPER	(1ULL << 0)

#define PERMISSIONS_ALL			PERMISSION_DEVICE_MAPPER

#endif /* SHIRUDO_PERMISSION_H */
