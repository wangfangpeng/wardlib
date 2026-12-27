#ifndef WARD_IO_H
#define WARD_IO_H

#include "ward_common.h"

#include <sys/types.h>
#include <sys/stat.h>

/* Private managed-file API. The caller walks an approved root, supplies its
 * trusted owner (0 for privileged use), and keeps the directory fd open.
 * Inputs are borrowed, all lengths count bytes. Outputs are fresh, disjoint
 * storage. Release each successful result before reusing its storage. */
typedef struct {
    int fd;
    uid_t owner;
} ward_dir_t;

typedef struct {
    const char *data;
    size_t length;
} ward_leaf_t;

typedef struct {
    int fd;
    struct stat info;
} ward_file_t;

typedef struct {
    ward_block_t block;
    size_t length;
    struct stat info;
} ward_blob_t;

/* Compare object, ownership, permissions, size and modification/change times.
 * A matching version alone is not a content or mount identity proof. */
int ward_fs_same_version(const struct stat *a, const struct stat *b);

/* On success the caller owns the fd and closes it exactly once. Use the
 * same fd for mapping and read fallback. The fallback rewinds but does not
 * close the exclusive fd. The convenience wrapper handles both steps.
 * The extra zero byte is outside length. Free the block with ward_free_zero. */
ward_err_t ward_fs_open_file(ward_dir_t dir, ward_leaf_t leaf, size_t limit, ward_file_t *file);
ward_err_t ward_fs_read_opened(const ward_file_t *file, ward_blob_t *out);
ward_err_t ward_fs_read_file(ward_dir_t dir, ward_leaf_t leaf, size_t limit, ward_blob_t *out);

typedef struct {
    char **names;
    size_t count;
    size_t bytes;
} ward_names_t;

/* Total name budget includes one terminator per entry. Reopen each name
 * through the checked API. This list does not pin the directory contents. */
ward_err_t ward_fs_list_conf_d(ward_dir_t dir, size_t max_count, size_t max_bytes,
                               ward_names_t *out);
/* Include the literal name ".conf" for consumers accepting an empty stem.
 * Checks, ordering and aggregate limits are identical to list_conf_d. */
ward_err_t ward_fs_list_conf_suffix(ward_dir_t dir, size_t max_count, size_t max_bytes,
                                    ward_names_t *out);
void ward_fs_free_names(ward_names_t *list);

typedef enum { WARD_UNPUBLISHED, WARD_DURABLE, WARD_VERIFY } ward_publication_t;
typedef struct {
    ward_publication_t state;
    int cause_errno;
    int cleanup_errno;
} ward_publish_result_t;

typedef struct {
    const struct stat *expected;
    gid_t group;
    mode_t mode;
} ward_publish_t;

/* Serialize all writers in this trusted directory through the entire call.
 * NULL expected requires absence. Otherwise supply the inspected version.
 * Owner is dir.owner. On WARD_VERIFY inspect disk before taking any action.
 * A cleanup error is secondary and must be reported independently. */
ward_err_t ward_fs_atomic_write(ward_dir_t dir, ward_leaf_t leaf, const void *data, size_t length,
                                ward_publish_t options, ward_publish_result_t *result);

/* Blocking fill. NULL allowed only for zero bytes. Source failure wipes
 * the full writable range and returns WARD_ENTROPY. */
ward_err_t ward_rand_bytes(void *data, size_t length);

typedef enum { WARD_EVENT_LOAD, WARD_EVENT_PUBLISH, WARD_EVENT_GENERATE } ward_event_code_t;
typedef enum { WARD_MODULE_WARDLIB, WARD_MODULE_PACK, WARD_MODULE_COMPAT } ward_module_t;
typedef struct {
    ward_event_code_t code;
    ward_module_t module;
    ward_err_t status;
    uint32_t count;
} ward_event_t;

typedef struct {
    int (*deliver)(void *context, const ward_event_t *event);
    void *context;
} ward_sink_t;

/* Call after unlocking. Synchronous, reentrant. No arbitrary strings.
 * Only aggregate counts of files, records or attempts. The sink borrows
 * event fields until return and returns zero on success. */
ward_err_t ward_audit(const ward_sink_t *sink, const ward_event_t *event, int required);

#endif
