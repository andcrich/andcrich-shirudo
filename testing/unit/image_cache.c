// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <curl/curl.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "config_image.h"
#include "config_update.h"
#include "dm_verity.h"
#include "image_cache.h"
#include "image_cache_test.h"
#include "paths.h"
#include "unit.h"

static char staging_path[PATH_MAX];
static struct unit_tmpdir tmpdir;
static pthread_t fetch_thread;
static atomic_bool sent_sigint;
static char removed_mapping[128];
static int mapping_error = -ENXIO;
static const char *const suffixes[] = { ".roothash", ".p7s", ".img", ".verity" };

int __wrap_fsetxattr(int fd, const char *name, const void *value, size_t size,
		     int flags)
{
	return 0;
}

int __wrap_seal_label(const char *path)
{
	return strscpy(staging_path, path, sizeof(staging_path)) < 0 ? -E2BIG : 0;
}

/* Without root there is no mapping to remove: record the name asked for. */
int __wrap_dm_verity_remove(struct dm_verity *device, bool deferred)
{
	if (strscpy(removed_mapping, device->name, sizeof(removed_mapping)) < 0)
		return -E2BIG;
	return mapping_error;
}

int __wrap_dm_verity_create(const struct config_image_open *image,
			    const char *name, struct dm_verity *out)
{
	return strscpy(out->name, name, sizeof(out->name)) < 0 ? -E2BIG : 0;
}

int __wrap_dm_verity_verify(const struct dm_verity *device,
			    const struct config_image_open *image)
{
	return 0;
}

int __wrap_config_image_open(const char *prefix, struct config_image_open *out)
{
	char path[PATH_MAX];

	for (size_t i = 0; i < ARRAY_SIZE(suffixes); i++) {
		if (strsprintf(path, sizeof(path), "%s%s", prefix, suffixes[i]) < 0)
			return -ENAMETOOLONG;
		if (access(path, F_OK))
			return -errno;
	}
	*out = (struct config_image_open){
		.data_fd = -1, .hash_fd = -1, .signature_fd = -1,
	};
	return 0;
}

/* Keep getaddrinfo busy after SIGINT to catch cleanup that waits for it. */
int getaddrinfo(const char *host, const char *service,
		const struct addrinfo *hints, struct addrinfo **result)
{
	struct timespec delay = { .tv_sec = 1 };

	if (strcmp(host, "image-cancel.invalid"))
		return EAI_NONAME;
	while (nanosleep(&delay, &delay) && errno == EINTR)
		;
	if (!atomic_exchange(&sent_sigint, true) &&
	    pthread_kill(fetch_thread, SIGINT))
		return EAI_SYSTEM;
	delay.tv_sec = 8;
	while (nanosleep(&delay, &delay) && errno == EINTR)
		;
	return EAI_AGAIN;
}

static int unexpected_verify(const struct config_image_open *image, void *ctx)
{
	EXPECT_TRUE(false);
	return -EINVAL;
}

static int verified(const struct config_image_open *image, void *ctx)
{
	return 0;
}

/* Whether download_perform() catches SIGINT with this build of libcurl. */
static bool quick_exit_enabled(void)
{
#if LIBCURL_VERSION_NUM >= 0x075700
	const struct curl_version_info_data *version =
		curl_version_info(CURLVERSION_NOW);
	CURL *curl = curl_easy_init();
	bool enabled;

	if (!curl)
		return false;
	enabled = (version->features & CURL_VERSION_ASYNCHDNS) &&
		  curl_easy_setopt(curl, CURLOPT_QUICK_EXIT, 1L) == CURLE_OK;
#if LIBCURL_VERSION_NUM < 0x081400
	if (version->version_num >= 0x081400)
		enabled = false;
#endif
	curl_easy_cleanup(curl);
	return enabled;
#else
	return false;
#endif
}

static void interrupted_download_removes_staging(void)
{
	const struct curl_version_info_data *version =
		curl_version_info(CURLVERSION_NOW);
	struct sigaction action = { .sa_handler = SIG_DFL };
	struct config_update_target target = {};
	struct timespec before, after;
	sigset_t signals;
	int ret;

	if (version->ares || !quick_exit_enabled())
		unit_skip("requires libcurl's threaded resolver and quick cleanup");
	unit_tmpdir_enter(&tmpdir, "shirudo-unit-image-cache");
	ASSERT_EQ(setenv("no_proxy", "*", 1), 0);
	sigemptyset(&action.sa_mask);
	ASSERT_EQ(sigaction(SIGINT, &action, NULL), 0);
	sigemptyset(&signals);
	sigaddset(&signals, SIGINT);
	ASSERT_EQ(sigprocmask(SIG_UNBLOCK, &signals, NULL), 0);
	fetch_thread = pthread_self();
	ASSERT_EQ(clock_gettime(CLOCK_MONOTONIC, &before), 0);
	ret = image_cache_fetch(".", "https://image-cancel.invalid/config", &target,
				unexpected_verify, NULL);
	ASSERT_EQ(clock_gettime(CLOCK_MONOTONIC, &after), 0);
	EXPECT_EQ(ret, IMAGE_FETCH_INTERRUPTED);
	EXPECT_LT(after.tv_sec - before.tv_sec, 6);
	EXPECT_EQ(sigaction(SIGINT, NULL, &action), 0);
	EXPECT_TRUE(action.sa_handler == SIG_DFL);
	ASSERT_TRUE(staging_path[0]);
	EXPECT_EQ(access(staging_path, F_OK), -1);
	EXPECT_EQ(errno, ENOENT);
	unit_tmpdir_leave(&tmpdir);
}

/* A fetch killed after its first file leaves this behind. */
static void fetch_removes_stale_staging(void)
{
	struct config_update_target target = {};
	const char *stale = "incoming-stale0";
	const char *root = "incoming-stale0/image.roothash";
	int fd;

	unit_tmpdir_enter(&tmpdir, "shirudo-unit-image-cache");
	ASSERT_EQ(mkdir(stale, 0700), 0);
	fd = open(root, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
	ASSERT_TRUE(fd >= 0);
	close(fd);
	mapping_error = -EIO;
	EXPECT_EQ(image_cache_fetch(".", "/dev/null/no-image", &target,
				    unexpected_verify, NULL), -ENOTDIR);
	EXPECT_EQ(access(root, F_OK), 0);
	mapping_error = -ENXIO;
	EXPECT_EQ(image_cache_fetch(".", "/dev/null/no-image", &target,
				    unexpected_verify, NULL), -ENOTDIR);
	EXPECT_STREQ(removed_mapping, "shirudo-verify-incoming-stale0");
	EXPECT_EQ(access(stale, F_OK), -1);
	EXPECT_EQ(errno, ENOENT);
	ASSERT_TRUE(staging_path[0]);
	EXPECT_EQ(access(staging_path, F_OK), -1);
	EXPECT_EQ(errno, ENOENT);
	unit_tmpdir_leave(&tmpdir);
}

static void failed_download_removes_staging(void)
{
	struct sigaction action = { .sa_handler = SIG_DFL };
	struct config_update_target target = {};

	unit_tmpdir_enter(&tmpdir, "shirudo-unit-image-cache");
	ASSERT_EQ(setenv("no_proxy", "*", 1), 0);
	sigemptyset(&action.sa_mask);
	ASSERT_EQ(sigaction(SIGINT, &action, NULL), 0);
	EXPECT_EQ(image_cache_fetch(".", "https://image-fail.invalid/config", &target,
				    unexpected_verify, NULL), -EIO);
	ASSERT_TRUE(staging_path[0]);
	EXPECT_EQ(access(staging_path, F_OK), -1);
	EXPECT_EQ(errno, ENOENT);
	unit_tmpdir_leave(&tmpdir);
}

static void fetch_publishes_and_reuses_the_whole_image(void)
{
	struct config_update_target target = {};
	char dir[PATH_MAX], file[PATH_MAX];
	int fd;

	unit_tmpdir_enter(&tmpdir, "shirudo-unit-image-cache");
	for (size_t i = 0; i < ARRAY_SIZE(suffixes); i++) {
		ASSERT_TRUE(strsprintf(file, sizeof(file), "source%s", suffixes[i]) > 0);
		fd = open(file, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
		ASSERT_TRUE(fd >= 0);
		ASSERT_EQ(write(fd, "x", 1), 1);
		close(fd);
	}
	mapping_error = 0;
	ASSERT_EQ(image_cache_fetch(".", "source", &target, verified, NULL), 0);
	ASSERT_EQ(image_cache_fetch(".", "source", &target, verified, NULL), 0);
	for (size_t i = 0; i < ARRAY_SIZE(suffixes); i++) {
		ASSERT_TRUE(strsprintf(file, sizeof(file), "%s%s", target.prefix,
				       suffixes[i]) > 0);
		EXPECT_EQ(unlink(file), 0);
		ASSERT_TRUE(strsprintf(file, sizeof(file), "source%s", suffixes[i]) > 0);
		EXPECT_EQ(unlink(file), 0);
	}
	ASSERT_TRUE(strscpy(dir, target.prefix, sizeof(dir)) > 0);
	ASSERT_TRUE(strrchr(dir, '/'));
	*strrchr(dir, '/') = '\0';
	EXPECT_EQ(rmdir(dir), 0);
	unit_tmpdir_leave(&tmpdir);
}

static const struct unit_case cases[] = {
	UNIT_CASE(interrupted_download_removes_staging),
	UNIT_CASE(failed_download_removes_staging),
	UNIT_CASE(fetch_removes_stale_staging),
	UNIT_CASE(fetch_publishes_and_reuses_the_whole_image),
	{}
};

UNIT_SUITE(image_cache, cases);
