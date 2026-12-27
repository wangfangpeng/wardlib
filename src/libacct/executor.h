#ifndef WARD_ACCT_EXECUTOR_H
#define WARD_ACCT_EXECUTOR_H

#include "identity.h"

/* Private HOST model of serialized, local execution. No credential or
 * accounting input, privileged operations, authentication or capability
 * output. Only the trusted executor constructs the provider and owns its
 * watermarks. Never populate provider state from an application request. */
typedef enum {
    AC_EXEC_NONE,
    AC_EXEC_SELF_PIPE,  /* ward_chkpwd, read only */
    AC_EXEC_GROUP_VIEW, /* file metadata predicate only, no verification */
    AC_EXEC_SELF_CHANGE,
    AC_EXEC_ADMIN_QUERY,
    AC_EXEC_ADMIN_CLEAR,
    AC_EXEC_LOCAL_FINAL, /* distinct local finalizer, never the read-only helper */
    AC_EXEC_DELEGATE,    /* disabled until B2 */
    AC_EXEC_END
} ac_exec_use;

/* The only request data. Identity and scope must be obtained independently. */
typedef struct {
    ac_exec_use use;
    ac_owner target;
    uint64_t request, operation;
} ac_exec_intent;

typedef struct {
    ac_owner actor;
    uint64_t pid, birth, principal, service, session;
    uint32_t ruid, euid, rgid, egid;
} ac_exec_actor;

typedef struct {
    ac_exec_intent intent;
    ac_exec_actor actor;
    uint64_t boot, epoch, config, credential, runtime;
    uint32_t target_uid;
} ac_exec_binding;

typedef struct {
    ac_exec_binding current;
    uint64_t mono;
    uint32_t actor_matches, target_matches;
    /* Group-view fixture only. Restrict to effective shadow group members. */
    uint32_t file_uid, file_gid, mode, shadow_gid;
} ac_exec_sample;

typedef struct {
    ac_exec_binding scope;
    uint64_t serial, issued, expires;
} ac_exec_grant;

typedef enum { AC_EX_UNAVAILABLE, AC_EX_FOUND, AC_EX_ABSENT } ac_exec_lookup;
typedef enum { AC_EX_ERROR, AC_EX_DATA, AC_EX_EOF, AC_EX_AGAIN, AC_EX_TIMEOUT } ac_exec_io;

enum { AC_EXEC_HEADER = 40, AC_EXEC_LENGTH = 512, AC_EXEC_MARK = 0xa5, AC_EXEC_RETRIES = 16 };
/* HOST-only synthetic stream, never accepted as a production request.
 * Header AC8 + version 1, u16 length, two zero bytes, then four u64s
 * (request, operation, service, session), all little endian. Exactly length
 * synthetic marks, one NUL and EOF. No user input or credential bytes.
 * A short read supplies 1..capacity bytes, other returns supply 0. The
 * trusted adapter enforces the absolute monotonic deadline on every pull. */
typedef ac_exec_io (*ac_exec_pull)(void *ctx, uint64_t deadline, unsigned char *out,
                                   size_t capacity, size_t *used);

typedef struct {
    void *ctx;
    /* Lookup by a trusted index, without deriving permissions from the frame.
     * The second sample is the point of revalidation under the applicable
     * lock. Both hooks must supply independent and current observations. */
    ac_exec_lookup (*lookup)(void *ctx, uint64_t request, ac_exec_grant *out);
    ac_exec_lookup (*observe)(void *ctx, uint64_t request, ac_exec_sample *out);
    ac_exec_pull pull; /* present only on the dedicated, read-only helper */
    uint64_t last_request, last_operation;
} ac_executor;

typedef enum {
    AC_EXEC_INVALID,
    AC_EXEC_DENIED,
    AC_EXEC_CHANGED,
    AC_EXEC_LATE,
    AC_EXEC_REPLAY,
    AC_EXEC_IO,
    AC_EXEC_TRUNCATED,
    AC_EXEC_FORMAT,
    AC_EXEC_LIMIT,
    AC_EXEC_READ_CHECKED,
    AC_EXEC_WRITE_CHECKED
} ac_exec_rc;

/* Both numbers increase strictly in this one serialized issuance stream.
 * After admission the pair remains spent even on I/O error or revocation.
 * Private diagnostics, not application-facing errors. CHECKED means only
 * that synthetic metadata matched, never a login, write or settlement. */
ac_exec_rc ac_exec_run(ac_executor *executor, const ac_exec_intent *intent);

#endif
