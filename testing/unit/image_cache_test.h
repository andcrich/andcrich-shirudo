/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_TEST_IMAGE_CACHE_H
#define SHIRUDO_TEST_IMAGE_CACHE_H

#include <stdbool.h>
#include <stddef.h>

struct dm_verity;
struct config_image_open;

int __wrap_fsetxattr(int fd, const char *name, const void *value, size_t size,
		     int flags);
int __wrap_seal_label(const char *path);
int __wrap_dm_verity_remove(struct dm_verity *device, bool deferred);
int __wrap_dm_verity_create(const struct config_image_open *image,
			    const char *name, struct dm_verity *out);
int __wrap_dm_verity_verify(const struct dm_verity *device,
			    const struct config_image_open *image);
int __wrap_config_image_open(const char *prefix, struct config_image_open *out);

#endif /* SHIRUDO_TEST_IMAGE_CACHE_H */
