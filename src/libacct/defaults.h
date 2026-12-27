#ifndef WARD_ACCT_DEFAULTS_H
#define WARD_ACCT_DEFAULTS_H

#include "records.h"

/* Private HOST model. Inputs are immutable and disjoint from outputs. No
 * default file, NSS provider, ID reservation, system clock or side effects. */
typedef enum {
    AC_DEF_OK,
    AC_DEF_ARGUMENT,
    AC_DEF_LIMIT,
    AC_DEF_FORMAT,
    AC_DEF_UNSUPPORTED,
    AC_DEF_DUPLICATE,
    AC_DEF_RANGE,
    AC_DEF_CONFLICT,
    AC_DEF_MISSING,
    AC_DEF_RESERVED,
    AC_DEF_IN_USE,
    AC_DEF_EXHAUSTED
} ac_def_rc;

typedef enum {
    AC_DEF_UID_MIN,
    AC_DEF_UID_MAX,
    AC_DEF_GID_MIN,
    AC_DEF_GID_MAX,
    AC_DEF_SYS_UID_MIN,
    AC_DEF_SYS_UID_MAX,
    AC_DEF_SYS_GID_MIN,
    AC_DEF_SYS_GID_MAX,
    AC_DEF_PASS_MIN,
    AC_DEF_PASS_MAX,
    AC_DEF_PASS_WARN,
    AC_DEF_METHOD,
    AC_DEF_SHA_MIN,
    AC_DEF_SHA_MAX,
    AC_DEF_SM3_ROUNDS,
    AC_DEF_UMASK,
    AC_DEF_HOME_MODE,
    AC_DEF_CREATE_HOME,
    AC_DEF_USER_GROUPS,
    AC_DEF_GROUP_MEMBERS,
    AC_DEF_KEYS
} ac_def_key;

typedef enum { AC_DEF_SM3 = 1, AC_DEF_SHA512, AC_DEF_SHA256 } ac_def_method;
typedef enum { AC_DEF_UNSET, AC_DEF_PRODUCT, AC_DEF_LOGIN, AC_DEF_COMMAND } ac_def_origin;

typedef struct {
    uint64_t value;
    size_t line; /* One-based within source, zero for built-ins or command overrides. */
    ac_def_origin origin;
} ac_def_value;

typedef struct {
    uint64_t source;
    ac_def_value values[AC_DEF_KEYS];
    size_t warnings, first_unknown;
} ac_defaults;

typedef struct {
    uint64_t source;
    ac_def_key key, other; /* AC_DEF_KEYS if the offending key is not modeled. */
    size_t line, other_line;
} ac_def_issue;

/* Parse a single trusted login.defs snapshot. Empty input selects only the
 * documented product defaults. No partial output on failure. issue is optional.
 * Age defaults are for new accounts only. No password algorithm is invoked. */
ac_def_rc ac_defaults_parse(ac_span file, uint64_t source, ac_defaults *out, ac_def_issue *issue);

/* Validate paired bounds and non-overlap even when no allocation is
 * needed (e.g. an existing group under a forced creation request). */
int ac_defaults_consistent(const ac_defaults *defs);

typedef enum { AC_ALLOC_NEXT, AC_ALLOC_HINT, AC_ALLOC_EXACT } ac_alloc_mode;
typedef struct {
    ac_kind table; /* AC_PASSWD and AC_GROUP are independent ID namespaces. */
    unsigned system;
    ac_alloc_mode mode;
    uint32_t candidate; /* First probe for HINT, mandatory selection for EXACT. */
    const uint32_t *reserved;
    size_t reserved_count;
    /* Supplied platform constraints, never inferred from host limits. */
    uint32_t id_ceiling;
    size_t row_limit, probe_limit;
} ac_alloc_request;

/* Requires an immutable, successfully validated ac_index_files snapshot.
 * Returns a proposal only. Revalidate the snapshot, range and exclusions
 * before committing. Numeric reuse must still create a fresh stable identity. */
ac_def_rc ac_defaults_allocate(const ac_defaults *defs, const ac_scratch *index,
                               const ac_alloc_request *request, uint32_t *out);

#endif
