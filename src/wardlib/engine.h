#ifndef WARD_ENGINE_H
#define WARD_ENGINE_H
#include "ward_io.h"

/* Private HOST API. Byte counts except where noted. Disjoint output storage. */
enum {
    WARD_ABI = 1,
    WARD_INPUT_MAX = 4096,
    WARD_DICT_MAX = 32,
    WARD_GROUP_BYTES = 32000000,
    WARD_RETIRED_MAX = 4,
    WARD_NAME_CAP = 256
};
typedef struct {
    unsigned version;
    size_t size;
#define SETTING(key, lo, hi, init) int key;
#include "settings.def"
#undef SETTING
} ward_policy_t;
typedef enum {
#define SETTING(key, lo, hi, init) WARD_KEY_##key,
#include "settings.def"
#undef SETTING
    WARD_KEY_COUNT
} ward_key_t;
/* Size is caller storage. An unsupported layout leaves it untouched. */
ward_err_t ward_policy_init_default(ward_policy_t *out, unsigned version, size_t size);
ward_err_t ward_policy_validate(const ward_policy_t *policy);

typedef struct {
    char leaf[WARD_NAME_CAP];
    size_t line, order;
    int fragment;
} ward_origin_t;
typedef struct {
    ward_policy_t policy;
    ward_origin_t origin[WARD_KEY_COUNT]; /* last assignment, order 0 = default */
} ward_config_t;
/* Caller pins the trusted set (same publication lock or immutable directory).
 * Optional fragments directory, then mandatory main file. Borrow all inputs.
 * On error preserve out. Native numeric grammar only. */
ward_err_t ward_config_read(ward_config_t *out, ward_dir_t root, ward_leaf_t file,
                            const ward_dir_t *fragments);

typedef struct ward_ctx ward_ctx_t;
typedef struct ward_snapshot ward_snapshot_t;
typedef struct {
    void *object;
    size_t bytes;   /* total retained bytes including object and file */
    size_t payload; /* dictionary file length */
    void (*release)(void *);
} ward_resource_t;
/* Internal provider. The caller pins one immutable set across the call.
 * Never exceed either remaining limit, including during acquisition. Only a
 * missing leaf returns NOENT. Transfer a complete owned resource on success,
 * leave an empty result on error. No user code runs under the context lock. */
typedef ward_err_t (*ward_loader_t)(void *arg, ward_leaf_t leaf, size_t available,
                                    size_t payload_limit, ward_resource_t *out);
typedef struct {
    uint64_t generation; /* live version after the operation, 0 if no live set */
    size_t attempted, loaded;
    ward_err_t status[WARD_DICT_MAX]; /* only [0, attempted) is defined */
} ward_report_t;
/* Build on one thread. Copy the policy and leaf names. Budget covers context
 * and every retained, retiring and staged snapshot, including provider bytes.
 * Failure clears a fresh output. Dictionary index is zero based. */
ward_err_t ward_ctx_create(const ward_policy_t *policy, size_t budget, ward_ctx_t **out);
ward_err_t ward_ctx_add_dict(ward_ctx_t *ctx, ward_leaf_t leaf, int optional, size_t *index);
/* Failed initial load seals the handle as unavailable. Reload is synchronous,
 * rejects concurrent writers, and either replaces the full set or keeps it. */
ward_err_t ward_ctx_finalize_load(ward_ctx_t *ctx, ward_loader_t load, void *arg,
                                  ward_report_t *report);
ward_err_t ward_reload(ward_ctx_t *ctx, ward_loader_t load, void *arg, ward_report_t *report);
/* Concurrent readers. Pair each successful acquire once with release. A view
 * is immutable for its lease. A failed acquire clears the output. */
ward_err_t ward_snapshot_acquire(ward_ctx_t *ctx, const ward_snapshot_t **out);
void ward_snapshot_release(const ward_snapshot_t *view);
const ward_policy_t *ward_snapshot_policy(const ward_snapshot_t *view);
uint64_t ward_snapshot_generation(const ward_snapshot_t *view);
const void *ward_snapshot_dict(const ward_snapshot_t *view, size_t index);
/* Owner must stop admission and drain callers before destruction. A pinned
 * view or active load returns BUSY. On success only, clears the handle. */
ward_err_t ward_ctx_destroy(ward_ctx_t **handle);
#endif
