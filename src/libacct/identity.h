#ifndef WARD_ACCT_IDENTITY_H
#define WARD_ACCT_IDENTITY_H

#include "records.h"

/* PRE-02 private HOST types. No storage representation or authorization API.
 * The caller serializes a map, owns all buffers, and keeps inputs immutable
 * and disjoint from outputs and scratch. Lengths are in bytes, no trailing NUL.
 * There is no heap allocation. Failures never change an existing map. */
enum { AC_ID_NAME_MAX = 255 };

typedef enum {
    AC_ID_OK,
    AC_ID_ARGUMENT,
    AC_ID_INVALID,
    AC_ID_LIMIT,
    AC_ID_MISSING,
    AC_ID_DUPLICATE,
    AC_ID_PROTECTED,
    AC_ID_CONFLICT
} ac_id_result;

/* Opaque nonzero fixture identifiers, not paths or system handles. */
typedef struct {
    uint64_t root, ns, id;
} ac_domain;

typedef struct {
    ac_domain domain;
    uint64_t epoch, issued, config;
} ac_id_version;

typedef struct {
    ac_domain domain;
    uint64_t serial, account;
} ac_owner;

typedef struct {
    ac_owner owner;
    uint64_t credential, runtime;
    uint32_t uid;
    uint8_t disabled, marked; /* independent synthetic changes since import */
    uint8_t size;
    char name[AC_ID_NAME_MAX];
} ac_subject;

typedef struct {
    ac_id_version version;
    size_t count;
    ac_subject rows[AC_ROWS];
} ac_id_map;

typedef struct {
    ac_id_version version;
    ac_subject target;
} ac_id_snapshot;

typedef enum {
    AC_NO_EDIT,
    AC_RENAME,
    AC_RENUMBER,
    AC_CREDENTIAL,
    AC_RUNTIME,
    AC_DISABLE,
    AC_ENABLE,
    AC_MARK,
    AC_UNMARK,
    AC_REMOVE,
    AC_EDIT_END /* exclusive upper bound */
} ac_id_op;

typedef struct {
    ac_id_op op;
    ac_span name; /* AC_RENAME only */
    uint64_t uid; /* AC_RENUMBER only */
} ac_id_edit;

/* Explicit first import into a zero-initialized map in a fresh nonzero domain.
 * The input files are synthetic and never retained. Scratch is caller-owned. */
ac_id_result ac_id_seed(ac_id_map *map, ac_domain domain, const ac_span files[AC_TABLES],
                        int gshadow, int split, ac_scratch *scratch);

/* Internal only. Index must come directly from ac_index_files on a known
 * active image. No rollback guarantee without the independent checkpoint. */
ac_id_result ac_id_projection(const ac_id_map *map, const ac_scratch *scratch);

/* Before admitting a restored map, compare every active binding with a trusted
 * independent checkpoint and the name/UID projection with a synthetic fileset.
 * Never use the rejected candidate for reads or writes. No automatic repair. */
ac_id_result ac_id_verify(const ac_id_map *map, const ac_id_map *expected,
                          const ac_span files[AC_TABLES], int gshadow, int split,
                          ac_scratch *scratch);

/* Snapshot owns its name copy and is empty on error. Ownership is weaker
 * than write validity. A retained owner may survive a rename, a snapshot cannot. */
ac_id_result ac_id_read(const ac_id_map *map, ac_span name, ac_id_snapshot *out);
ac_id_result ac_id_bound(const ac_id_map *map, ac_owner owner);

/* Conditional metadata transitions. Caller supplies a captured version for
 * absence checks or a full snapshot for existing targets. No credential input. */
ac_id_result ac_id_reconfigure(ac_id_map *map, ac_id_version expected);
ac_id_result ac_id_add(ac_id_map *map, ac_id_version expected, ac_span name, uint64_t uid);
ac_id_result ac_id_apply(ac_id_map *map, const ac_id_snapshot *expected, ac_id_edit edit);

#endif
