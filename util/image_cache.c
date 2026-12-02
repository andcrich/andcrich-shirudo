// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "config_image.h"
#include "config_update.h"
#include "crypto.h"
#include "dm_verity.h"
#include "hex.h"
#include "image_cache.h"
#include "io.h"
#include "log.h"
#include "paths.h"
#include "seal.h"

struct image_download {
	int fd;
	int err;	/* why the last write was refused */
	__u64 limit;
	__u64 written;
};

/* The files of an image, each fetched into staging as image<suffix>. */
static const struct {
	const char *suffix;
	__u64 max_bytes;
} files[] = {
	{ ".roothash", 65 },
	{ ".p7s", CONFIG_IMAGE_SIG_MAX },
	{ ".img", CONFIG_IMAGE_MAX_BYTES },
	{ ".verity", CONFIG_IMAGE_MAX_BYTES },
};

/* A resolver thread can receive a process-directed SIGINT. */
static _Atomic bool download_interrupted;

#ifdef __GCC_ATOMIC_BOOL_LOCK_FREE
_Static_assert(__GCC_ATOMIC_BOOL_LOCK_FREE == 2, "SIGINT requires lock-free atomics");
#endif

static void download_sigint(int sig)
{
	download_interrupted = true;
}

static int download_enable_quick_exit(CURL *curl)
{
#if LIBCURL_VERSION_NUM >= 0x075700
	const struct curl_version_info_data *version =
		curl_version_info(CURLVERSION_NOW);

#if LIBCURL_VERSION_NUM < 0x081400
	if (version->version_num >= 0x081400)
		return -EOPNOTSUPP;
#endif
	if (!(version->features & CURL_VERSION_ASYNCHDNS) ||
	    curl_easy_setopt(curl, CURLOPT_QUICK_EXIT, 1L) != CURLE_OK)
		return -EOPNOTSUPP;
	return 0;
#else
	return -EOPNOTSUPP;
#endif
}

static int download_multi_perform(CURL *curl, CURLcode *result)
{
#if LIBCURL_VERSION_NUM >= 0x081400
	const struct curl_version_info_data *version =
		curl_version_info(CURLVERSION_NOW);
#endif
	CURLMcode status;
	CURLMsg *message;
	CURLM *multi;
	int running, left, ret = -EIO;

	multi = curl_multi_init();
	if (!multi)
		return -ENOMEM;
#if LIBCURL_VERSION_NUM >= 0x081400
	if (version->version_num >= 0x081400 &&
	    curl_multi_setopt(multi, CURLMOPT_QUICK_EXIT, 1L) != CURLM_OK)
		goto out;
#endif
	if (curl_multi_add_handle(multi, curl) != CURLM_OK)
		goto out;
	while (!download_interrupted) {
		status = curl_multi_perform(multi, &running);
		if (status != CURLM_OK)
			goto remove;
		if (!running || download_interrupted)
			break;
		if (curl_multi_poll(multi, NULL, 0, 1000, NULL) != CURLM_OK)
			goto remove;
	}
	if (download_interrupted) {
		ret = -EINTR;
		goto remove;
	}
	message = curl_multi_info_read(multi, &left);
	if (message && message->msg == CURLMSG_DONE) {
		*result = message->data.result;
		ret = 0;
	}
remove:
	curl_multi_remove_handle(multi, curl);
out:
	curl_multi_cleanup(multi);
	return ret;
}

static int download_perform(CURL *curl, CURLcode *result)
{
	struct sigaction action = { .sa_handler = download_sigint };
	struct sigaction previous;
	bool interruptible = false;
	int ret;

	if (sigaction(SIGINT, NULL, &previous))
		return -errno;
	/*
	 * Keep the inherited action when libcurl may block in the resolver
	 * or wait for a resolver thread after the transfer aborts.
	 */
	if (previous.sa_handler == SIG_DFL)
		interruptible = !download_enable_quick_exit(curl);
	if (!interruptible) {
		*result = curl_easy_perform(curl);
		return 0;
	}
	download_interrupted = false;
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGINT, &action, NULL))
		return -errno;
	ret = download_multi_perform(curl, result);
	if (sigaction(SIGINT, &previous, NULL))
		return -errno;
	return download_interrupted ? IMAGE_FETCH_INTERRUPTED : ret;
}

static size_t download_write(char *data, size_t size, size_t count, void *ctx)
{
	struct image_download *download = ctx;
	size_t bytes;
	int ret;

	if (check_mul_overflow(size, count, &bytes)) {
		download->err = -EFBIG;
		return 0;
	}
	if (bytes > download->limit - download->written) {
		download->err = -EFBIG;
		return 0;
	}
	ret = write_complete(download->fd, data, bytes);
	if (ret) {
		download->err = ret;
		return 0;
	}
	download->written += bytes;
	return bytes;
}

static int download_https(const char *source, struct image_download *download)
{
	CURLcode result = CURLE_FAILED_INIT;
	CURL *curl;
	int ret;

	curl = curl_easy_init();
	if (!curl)
		return -ENOMEM;
	ret = tls_curl_policy(curl, NULL);
	if (ret)
		goto out;
	if (curl_easy_setopt(curl, CURLOPT_URL, source) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https") != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR,
			     "https") != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 5L) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 30L) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 1024L) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, 60L) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION,
			     download_write) != CURLE_OK ||
	    curl_easy_setopt(curl, CURLOPT_WRITEDATA, download) != CURLE_OK) {
		ret = -EINVAL;
		goto out;
	}
	ret = download_perform(curl, &result);
	if (!ret && result != CURLE_OK)
		ret = download->err ? download->err : -EIO;
out:
	curl_easy_cleanup(curl);
	return ret;
}

static int copy_local(const char *source, struct image_download *download)
{
	char buffer[65536];
	struct stat st;
	ssize_t n;
	int fd, ret = 0;

	fd = open(source, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (fd < 0)
		return -errno;
	if (fstat(fd, &st)) {
		ret = -errno;
		goto out;
	}
	if (!S_ISREG(st.st_mode) || st.st_size < 0 ||
	    (__u64)st.st_size > download->limit) {
		ret = -EINVAL;
		goto out;
	}
	while ((n = read(fd, buffer, sizeof(buffer))) != 0) {
		if (n < 0) {
			if (errno == EINTR)
				continue;
			ret = -errno;
			break;
		}
		if (download_write(buffer, 1, n, download) != (size_t)n) {
			ret = download->err;
			break;
		}
	}
out:
	close(fd);
	return ret;
}

static int fetch_file(const char *source, const char *destination, __u64 max)
{
	struct image_download download = { .limit = max };
	int fd, ret;

	fd = open(destination,
		  O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
	if (fd < 0)
		return -errno;
	download.fd = fd;
	ret = fsetxattr(fd, XATTR_SEAL, SEAL_LABEL,
			strlen(SEAL_LABEL), 0) ? -errno : 0;
	if (!ret)
		ret = str_has_prefix(source, "https://") ?
			download_https(source, &download) :
			copy_local(source, &download);
	if (!ret && fsync(fd))
		ret = -errno;
	close(fd);
	return ret;
}

static int remove_staging(int cache, const char *staging)
{
	char name[32];
	int dir, ret = 0;
	size_t i;

	dir = seal_open_child(cache, staging, O_RDONLY | O_DIRECTORY);
	if (dir < 0)
		return dir == -ENOENT ? 0 : dir;
	for (i = 0; i < ARRAY_SIZE(files); i++) {
		if (strsprintf(name, sizeof(name), "image%s",
			       files[i].suffix) < 0) {
			ret = -ENAMETOOLONG;
			break;
		}
		if (unlinkat(dir, name, 0) && errno != ENOENT && !ret)
			ret = -errno;
	}
	close(dir);
	if (unlinkat(cache, staging, AT_REMOVEDIR) && !ret)
		ret = -errno;
	return ret;
}

static int incoming_mapping_name(const char *staging, char *name,
				 size_t size)
{
	if (strsprintf(name, size, "shirudo-verify-%s", staging) < 0)
		return -ENAMETOOLONG;
	return 0;
}

/* Verify downloads before publishing their root-hash-named cache files. */
static int verify_incoming(const struct config_image_open *opened,
			   const char *staging, bool *keep_staging)
{
	struct dm_verity device = {
		.data_loop_fd = -1,
		.hash_loop_fd = -1,
	};
	int ret, cleanup;
	char name[128];

	ret = incoming_mapping_name(staging, name, sizeof(name));
	if (ret)
		return ret;
	*keep_staging = true;
	ret = dm_verity_create(opened, name, &device);
	if (ret)
		return ret;
	ret = dm_verity_verify(&device, opened);
	cleanup = dm_verity_remove(&device, true);
	if (cleanup)
		pr_warn("image: cannot remove incoming mapping: %s",
			strerror(-cleanup));
	else
		*keep_staging = false;
	dm_verity_close(&device);
	return ret ? ret : cleanup;
}

static int remove_stale_mapping(const char *staging)
{
	struct dm_verity device = {
		.data_loop_fd = -1,
		.hash_loop_fd = -1,
	};
	int ret;

	ret = incoming_mapping_name(staging, device.name, sizeof(device.name));
	if (!ret)
		ret = dm_verity_remove(&device, true);
	return ret == -ENXIO ? 0 : ret;
}

static bool staging_name(const char *name)
{
	if (!str_skip_prefix(&name, "incoming-") || strlen(name) != 6)
		return false;
	for (; *name; name++) {
		if (!strchr("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
			    *name))
			return false;
	}
	return true;
}

static void remove_stale_staging(int cache)
{
	struct dirent *entry;
	int fd, staging, ret;
	DIR *dir;

	fd = fcntl(cache, F_DUPFD_CLOEXEC, 0);
	if (fd < 0)
		return;
	dir = fdopendir(fd);
	if (!dir) {
		close(fd);
		return;
	}
	while ((entry = readdir(dir))) {
		if (!staging_name(entry->d_name))
			continue;
		staging = seal_open_child(cache, entry->d_name,
					  O_RDONLY | O_DIRECTORY);
		if (staging < 0)
			continue;
		close(staging);
		ret = remove_stale_mapping(entry->d_name);
		if (!ret)
			ret = remove_staging(cache, entry->d_name);
		if (ret)
			pr_warn("image: cannot remove stale staging %s: %s",
				entry->d_name, strerror(-ret));
	}
	closedir(dir);
}

static int publish_image(int cache, const char *staging, const char *root)
{
	int dir, ret;

	dir = seal_open_child(cache, staging, O_RDONLY | O_DIRECTORY);
	if (dir < 0)
		return dir;
	ret = fsync(dir) ? -errno : 0;
	close(dir);
	if (!ret && renameat2(cache, staging, cache, root, RENAME_NOREPLACE) &&
	    errno != EEXIST)
		ret = -errno;
	if (!ret && fsync(cache))
		ret = -errno;
	return ret;
}

static int fetch_into(int cache, const char *cache_path, const char *source,
		      const char *staging,
		      struct config_update_target *target,
		      image_cache_verify_fn verify, void *ctx)
{
	const char *name = staging + strlen(cache_path) + 1;
	struct config_image_open opened;
	char incoming[PATH_MAX], from[PATH_MAX], to[PATH_MAX];
	bool keep_staging = false;
	char hex[65];
	int ret;
	size_t i;

	ret = seal_label(staging);
	if (ret)
		goto out;
	if (strsprintf(incoming, sizeof(incoming), "%s/image", staging) < 0) {
		ret = -ENAMETOOLONG;
		goto out;
	}
	for (i = 0; i < ARRAY_SIZE(files); i++) {
		if (!verify && !strcmp(files[i].suffix, ".p7s"))
			continue;
		if (strsprintf(from, sizeof(from), "%s%s", source, files[i].suffix) < 0 ||
		    strsprintf(to, sizeof(to), "%s%s", incoming, files[i].suffix) < 0) {
			ret = -ENAMETOOLONG;
			goto out;
		}
		ret = fetch_file(from, to, files[i].max_bytes);
		if (ret)
			goto out;
	}
	ret = verify ? config_image_open(incoming, &opened) :
		       config_image_open_unsigned(incoming, &opened);
	if (ret)
		goto out;
	ret = verify ? verify(&opened, ctx) : 0;
	if (!ret)
		ret = verify_incoming(&opened, name, &keep_staging);
	if (!ret) {
		memcpy(target->root_hash, opened.image.root_hash, 32);
		hex_encode(target->root_hash, 32, hex);
		if (strsprintf(target->prefix, sizeof(target->prefix), "%s/%s/image",
			       cache_path, hex) < 0)
			ret = -ENAMETOOLONG;
	}
	config_image_close(&opened);
	if (ret)
		goto out;
	ret = publish_image(cache, name, hex);
	if (ret)
		goto out;
	ret = verify ? config_image_open(target->prefix, &opened) :
		       config_image_open_root(target->prefix, target->root_hash,
					      &opened);
	if (!ret) {
		if (memcmp(opened.image.root_hash, target->root_hash, 32))
			ret = -EKEYREJECTED;
		config_image_close(&opened);
	}
out:
	if (!keep_staging) {
		int cleanup = remove_staging(cache, name);

		if (cleanup)
			pr_warn("image: cannot remove staging %s: %s",
				name, strerror(-cleanup));
	}
	return ret;
}

/* Without verify the image is a program image, which has no signature. */
static int cache_fetch(const char *cache_path, const char *source,
		       struct config_update_target *target,
		       image_cache_verify_fn verify, void *ctx)
{
	char staging[PATH_MAX];
	int cache, ret;

	if (strsprintf(staging, sizeof(staging), "%s/incoming-XXXXXX",
		       cache_path) < 0)
		return -ENAMETOOLONG;
	cache = open(cache_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (cache < 0)
		return -errno;
	remove_stale_staging(cache);
	if (!mkdtemp(staging))
		ret = -errno;
	else
		ret = fetch_into(cache, cache_path, source, staging, target, verify, ctx);
	close(cache);
	return ret;
}

int image_cache_fetch(const char *cache_path, const char *source,
		      struct config_update_target *target,
		      image_cache_verify_fn verify, void *ctx)
{
	return verify ? cache_fetch(cache_path, source, target, verify, ctx) :
			-EINVAL;
}

int image_cache_add(const char *cache_path, const char *source,
		    struct config_update_target *target)
{
	return cache_fetch(cache_path, source, target, NULL, NULL);
}
