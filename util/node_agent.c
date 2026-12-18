// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "config.h"
#include "hex.h"
#include "io.h"
#include "json.h"
#include "log.h"
#include "malloc.h"
#include "measured.h"
#include "node_agent.h"
#include "paths.h"
#include "seal.h"
#include "upatch.h"
#include "upatch_verify.h"

#define NODE_MANIFEST_MAX	(MEASURED_MAX * (UPATCH_NAME_MAX + 160U) + 32U)
#define NODE_DIGEST_HEX		(2 * UPATCH_PAYLOAD_HASH_LEN + 1)

asm(".pushsection .rodata.node_startup,\"a\"\n"
	".global node_startup_begin, node_startup_end\n"
	"node_startup_begin:\n"
	".incbin \"util/node-startup.cjs\"\n"
	"node_startup_end:\n"
	".popsection\n");

static int dir_check(void)
{
	struct stat st;

	if (lstat(NODE_DIR, &st))
		return -errno;
	if (!S_ISDIR(st.st_mode) || st.st_uid || (st.st_mode & 0022) ||
	    !seal_parent_labeled(NODE_DIR "/."))
		return -EPERM;
	return 0;
}

int node_agent_dir_prepare(void)
{
	int ret;

	if (mkdir(NODE_DIR, 0755))
		return errno == EEXIST ? dir_check() : -errno;

	ret = chmod(NODE_DIR, 0755) ? -errno : seal_label(NODE_DIR);
	if (ret)
		rmdir(NODE_DIR);
	return ret;
}

static int publish(const char *path, const void *data, size_t len, size_t max)
{
	size_t old_len = 0;
	__u8 *old;
	int fd, ret;

	fd = seal_open_read(path);
	if (fd == -ENOENT)
		return seal_write_file_mode(path, data, len, 0644);
	if (fd < 0)
		return fd;
	ret = read_fd(fd, path, max, &old, &old_len);
	close(fd);
	if (ret)
		return ret;
	ret = old_len == len && !memcmp(data, old, len) ? 0 :
	      seal_write_file_mode(path, data, len, 0644);
	xfree(old, old_len + 1);
	return ret;
}

struct projection {
	struct json_emit	manifest;
	char			(*digests)[NODE_DIGEST_HEX];
	size_t			count;
};

static int project_module(struct projection *projection, const char *name,
			  const char *payload_hex)
{
	__u8 digest[UPATCH_PAYLOAD_HASH_LEN];
	char path[sizeof(NODE_DIR) + NODE_DIGEST_HEX + sizeof(".cjs")];
	struct upatch u;
	const void *module;
	__u32 len;
	int ret;

	if (hex_decode(payload_hex, digest, sizeof(digest)))
		return -EINVAL;
	if (strsprintf(path, sizeof(path), NODE_DIR "/%s.cjs", payload_hex) < 0)
		return -EINVAL;
	ret = upatch_archive_verify(name, digest, &u);
	if (ret)
		return ret;
	module = upatch_signed_node(&u, &len);
	if (u.hdr.type != UPATCH_TYPE_NODE || upatch_is_unload(&u) || !module)
		ret = -ESTALE;
	else
		ret = publish(path, module, len, UPATCH_FILE_MAX);
	upatch_close(&u);
	if (ret)
		return ret;
	memcpy(projection->digests[projection->count++], payload_hex,
	       NODE_DIGEST_HEX);
	json_obj_open(&projection->manifest);
	json_kv_string(&projection->manifest, "name", name);
	json_kv_string(&projection->manifest, "payload", payload_hex);
	json_obj_close(&projection->manifest);
	return projection->manifest.err;
}

static int project_member(const char *name, const char *payload_hex, __u32 type,
			  void *ctx)
{
	if (type != UPATCH_TYPE_NODE)
		return 0;
	return project_module(ctx, name, payload_hex);
}

static bool current_module(const struct projection *projection, const char *file)
{
	size_t i;

	for (i = 0; i < projection->count; i++)
		if (!memcmp(projection->digests[i], file, NODE_DIGEST_HEX - 1))
			return true;
	return false;
}

/*
 * A process that read the previous manifest may race a removal. The
 * startup script reports the missing module for that process.
 */
static int remove_retired_modules(const struct projection *projection)
{
	struct dirent *entry;
	DIR *dir;
	int ret = 0;

	dir = opendir(NODE_DIR);
	if (!dir)
		return -errno;
	while ((entry = readdir(dir))) {
		const char *file = entry->d_name;
		size_t len = strlen(file);

		if (len != NODE_DIGEST_HEX - 1 + strlen(".cjs") ||
		    !name_has_suffix(file, len, ".cjs") ||
		    current_module(projection, file))
			continue;
		if (unlinkat(dirfd(dir), file, 0) && errno != ENOENT && !ret)
			ret = -errno;
	}
	closedir(dir);
	return ret;
}

static int reconcile(const struct measured_set *set)
{
	struct config cfg __cleanup(config_clear);
	struct projection projection = {
		.manifest = { .max = NODE_MANIFEST_MAX },
	};
	size_t startup_len = (size_t)(node_startup_end - node_startup_begin);
	const char *mode = "off";
	int ret;

	ret = config_load(&cfg);
	if (ret)
		return ret;
	projection.digests = xcalloc(MEASURED_MAX, sizeof(*projection.digests));
	if (!projection.digests)
		return -ENOMEM;
	if (!cfg.node_valid)
		pr_warn("Node.js startup: invalid node settings; startup activation is off");
	else if (cfg.node_startup)
		mode = cfg.node_mode == NODE_PATCH_ENFORCE ? "enforce" : "report";
	json_obj_open(&projection.manifest);
	json_kv_string(&projection.manifest, "mode", mode);
	json_arr_open(&projection.manifest, "modules");
	if (cfg.node_valid && cfg.node_startup)
		ret = measured_each(set, project_member, &projection);
	json_arr_close(&projection.manifest);
	json_obj_close(&projection.manifest);
	if (!ret)
		ret = projection.manifest.err;
	if (!ret)
		ret = publish(NODE_MANIFEST_PATH, projection.manifest.buf,
			      projection.manifest.len, NODE_MANIFEST_MAX);
	if (!ret)
		ret = publish(NODE_STARTUP_PATH, node_startup_begin, startup_len,
			      startup_len);
	if (!ret)
		ret = remove_retired_modules(&projection);
	xfree(projection.manifest.buf, projection.manifest.cap);
	xfree(projection.digests, MEASURED_MAX * sizeof(*projection.digests));
	return ret;
}

int node_agents_reconcile(const struct measured_set *set)
{
	int ret = node_agent_dir_prepare();

	if (ret)
		return ret;
	ret = reconcile(set);
	if (ret && unlink(NODE_MANIFEST_PATH) && errno != ENOENT)
		pr_err("Node.js startup: could not clear the stale startup view: %s",
		       strerror(errno));
	return ret;
}

int node_agents_reconcile_boot(void)
{
	struct measured_set *set;
	int ret;

	ret = measured_set_boot(&set);
	if (ret)
		return ret;
	ret = node_agents_reconcile(set);
	measured_set_free(set);
	return ret;
}
