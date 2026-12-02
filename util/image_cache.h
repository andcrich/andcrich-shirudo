/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_IMAGE_CACHE_H
#define SHIRUDO_IMAGE_CACHE_H

struct config_update_target;
struct config_image_open;

typedef int (*image_cache_verify_fn)(const struct config_image_open *image,
				     void *ctx);

#define IMAGE_FETCH_INTERRUPTED 1

/*
 * The caller holds the update lock and owns the sealed cache directory,
 * where a fetch first removes the staging and the mapping of a fetch that
 * was killed. verify authenticates the root before a kernel mapping is
 * created.
 * IMAGE_FETCH_INTERRUPTED when SIGINT stopped an HTTPS transfer. A failed
 * HTTPS fetch can leave libcurl's resolver thread running (CURLOPT_QUICK_EXIT),
 * so the caller exits after a failure instead of fetching again.
 */
int image_cache_fetch(const char *cache_path, const char *source,
		      struct config_update_target *target,
		      image_cache_verify_fn verify, void *ctx);

/*
 * The same for a program image, which has no signature and is three
 * files: the copy is read through a mapping under the root its own file
 * names and kept under that root. This gives the image no status; only a
 * config that lists the root does.
 */
int image_cache_add(const char *cache_path, const char *source,
		    struct config_update_target *target);

#endif /* SHIRUDO_IMAGE_CACHE_H */
