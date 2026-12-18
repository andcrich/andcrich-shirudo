/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * /etc/shirudo/shirudo.conf reader.
 */

#ifndef SHIRUDO_CONFIG_H
#define SHIRUDO_CONFIG_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/compiler.h>
#include <shirudo/misc.h>


#define OWNER_AUTH_MAX	256
#define TPM_TCTI_MAX	256
#define TLS_HOSTS_MAX	1024
#define MAP_EXPORT_PATH_MAX	4096
#define MAP_EXPORT_ENDPOINT_MAX	2048
#define MAP_EXPORT_URI_MAX	2048
#define MAP_EXPORT_LOG_RECORD_MAX_DEFAULT	(1u * 1024u * 1024u)
#define MAP_EXPORT_OTLP_MAX_DEFAULT		(4u * 1024u * 1024u)
#define ENROLL_URL_MAX	2048
#define ENROLL_CA_FILE_MAX	4096
#define ENROLL_PROVIDER_MAX	8
#define TENANT_TOKEN_FILE_MAX	4096

enum node_patch_mode {
	NODE_PATCH_REPORT,
	NODE_PATCH_ENFORCE,
};

struct config {
	bool		node_valid;
	bool		node_startup;
	bool		node_runtime;
	enum node_patch_mode node_mode;
	__u64		eventlog_max_bytes;	/* 0 = unlimited */
	/*
	 * Owner-hierarchy auth used to define the NV index on TPMs whose
	 * owner auth is set. Empty (len 0) = empty-password session.
	 */
	char		tpm_owner_auth[OWNER_AUTH_MAX] __sensitive;
	size_t		tpm_owner_auth_len;
	/*
	 * The TCTI of util/tpm.c, empty for /dev/tpmrm0; the environment
	 * overrides it.
	 */
	char		tpm_tcti[TPM_TCTI_MAX];
	/* Exact DNS names that may negotiate classical TLS key exchange. */
	bool		tls_classical_hosts_valid;
	char		tls_classical_hosts[TLS_HOSTS_MAX];
	/* Empty sinks are idle. */
	bool		map_export_valid;
	char		map_export_json_path[MAP_EXPORT_PATH_MAX];
	char		map_export_otel_endpoint[MAP_EXPORT_ENDPOINT_MAX];
	bool		map_export_otel_insecure;
	__u32		map_export_otel_retries;
	char		map_export_s3_uri[MAP_EXPORT_URI_MAX];
	__u32		map_export_log_record_max_bytes;
	__u32		map_export_otlp_max_bytes;
	/* An empty URL leaves self-enrollment off. */
	bool		enroll_valid;
	char		enroll_url[ENROLL_URL_MAX];
	char		enroll_ca_file[ENROLL_CA_FILE_MAX];
	char		enroll_provider[ENROLL_PROVIDER_MAX];
	/* The file of the token the backend's services know the tenant by. */
	bool		tenant_valid;
	char		tenant_token_file[TENANT_TOKEN_FILE_MAX];
};

/* A missing file is not an error. */
int config_load(struct config *cfg) __must_check;

/*
 * Scrub a config, which holds the TPM owner's authorization; declare one
 * on the stack with __cleanup(config_clear).
 */
void config_clear(struct config *cfg);

/* Testable path-specific loader; unlike config_load(), no env. */
int config_load_path(struct config *cfg, const char *path) __must_check;
/* The same from an open descriptor, read from its start. */
int config_load_fd(struct config *cfg, int fd, const char *label) __must_check;

#endif /* SHIRUDO_CONFIG_H */
