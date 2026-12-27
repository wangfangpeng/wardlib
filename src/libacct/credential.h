#ifndef WARD_ACCT_CREDENTIAL_H
#define WARD_ACCT_CREDENTIAL_H

#include "check.h"
#include "failure.h"
#include "inventory.h"
#include "policy.h"

/* Private trusted adapter. No credential, plaintext, record or data-dependent
 * error strings may be logged. Inputs are borrowed, immutable and disjoint
 * from output. An absent platform provider is never an implicit success. */
typedef enum {
    AC_CRED_OK,
    AC_CRED_ARGUMENT,
    AC_CRED_DENIED,
    AC_CRED_RECORD,
    AC_CRED_UNSUPPORTED,
    AC_CRED_QUALITY,
    AC_CRED_MISMATCH,
    AC_CRED_REUSE,
    AC_CRED_INTERNAL,
    AC_CRED_CONFLICT
} ac_cred_rc;

typedef struct {
    size_t length;
    char data[AC_ENCODED_MAX];
} ac_encoded;

/* This callback is a trusted platform service, not a wire protocol. It must
 * check the old value when supplied, exclude current and ALL history entries,
 * request a new 16-character salt from the system and use the selected libc
 * policy. No fallback, caching or deferred access to the arguments. */
typedef struct {
    void *ctx;
    uint64_t generation;
    ac_scheme scheme;
    uint32_t rounds;
    ac_cred_rc (*replace)(void *ctx, const ac_policy_plan *policy, ac_span current,
                          const ac_history *history, ac_span old, ac_span value, ac_scheme scheme,
                          uint32_t rounds, ac_encoded *out);
} ac_provider;

typedef struct {
    ward_ctx_t *quality;
    const ac_provider *provider;
    ac_policy_view view;
    ac_span gecos, history; /* trusted full row without LF, even for zero entries */
    ac_owner history_owner;
    /* Archive batch only. The monitor supplies a trusted time sample and
     * fixed boot offset, never the failure count or decision. */
    ac_fail_time failure_time;
    uint64_t boot_floor;
} ac_credential_source;

typedef struct {
    ac_encoded next;
    size_t length;
    char row[AC_HISTORY_BYTES]; /* canonical history row including LF */
    unsigned old_skipped;
} ac_replacement;

typedef struct ac_credential ac_credential;
ac_cred_rc ac_cred_prepare(const ac_credential_source *src, ac_span old, ac_span value,
                           ac_credential **out);
/* Consume the plan while the caller holds the publication lock for policy,
 * identity, history and provider. Outputs belong only to the transaction.
 * Providers and quality contexts remain live until take or drop. */
ac_cred_rc ac_cred_take(ac_credential **plan, const ac_credential_source *now, ac_replacement *out);
/* Compare domain-wide restrictions without imposing identical per-account
 * channels. Each plan must still be individually rechecked at commit. */
int ac_cred_same_policy(const ac_credential *a, const ac_credential *b);
void ac_cred_drop(ac_credential **plan);
void ac_replacement_clear(ac_replacement *output);

#endif
