#ifndef WARD_ACCT_LEDGER_H
#define WARD_ACCT_LEDGER_H

#include "executor.h"
#include "failure.h"

/* One trusted HOST service per owner, with a single mutex covering policy
 * and state. No filesystem, credential, account or application callbacks.
 * Only a trusted coordinator opens, reloads, ticks and closes a service.
 * Stop callers before close. Providers do not block, cancel or re-enter. */
typedef struct ac_ledger ac_ledger;
typedef enum {
    AC_LEDGER_OK,
    AC_LEDGER_INVALID,
    AC_LEDGER_DENIED,
    AC_LEDGER_CONFLICT,
    AC_LEDGER_REPEATED,
    AC_LEDGER_IGNORED,
    AC_LEDGER_LOCKED,
    AC_LEDGER_RESTRICTED,
    AC_LEDGER_LIMIT,
    AC_LEDGER_IO,
    AC_LEDGER_RECOVERY
} ac_ledger_rc;

enum { AC_LEDGER_BYTES = 256 + AC_FAIL_CAP * 40, AC_LEDGER_KEY = 224 };
typedef struct {
    unsigned char data[AC_LEDGER_BYTES];
} ac_ledger_image;

typedef struct {
    uint64_t generation;
    ac_ledger_image image;
} ac_ledger_anchor; /* independent trusted manifest in this HOST fixture */

typedef struct {
    unsigned char data[AC_LEDGER_KEY];
} ac_ledger_receipt;

/* A trusted finalizer supplies the original ticket and outcome. Flags on
 * target are current, binding equals the executor's non-failure runtime
 * version. On query, ticket and outcome are ignored. */
typedef struct {
    ac_fail_time now;
    ac_fail_target target;
    ac_fail_ticket ticket;
    ac_fail_outcome outcome;
} ac_ledger_event;

typedef enum { AC_STORE_UNCERTAIN, AC_STORE_UNCHANGED, AC_STORE_DURABLE } ac_store_result;
typedef struct {
    void *ctx;
    ac_fail_target owner;
    ac_fail_policy policy;
    ac_exec_lookup (*clock)(void *ctx, ac_fail_time *time);
    ac_exec_lookup (*grant)(void *ctx, uint64_t request, ac_exec_grant *grant);
    ac_exec_lookup (*observe)(void *ctx, uint64_t request, ac_exec_sample *sample,
                              ac_ledger_event *event);
    /* Indexed by either number in the current owner/boot namespace. Never
     * discard a receipt before the trusted retention and delivery horizon. */
    ac_exec_lookup (*receipt)(void *ctx, uint64_t request, uint64_t operation,
                              ac_ledger_receipt *out);
    /* Atomically compare the old generation and store its successor with
     * receipt and audit. NULL receipt means creation or clock checkpoint.
     * UNCHANGED certifies no effect. Any uncertainty quarantines this handle.
     * Inputs are borrowed for this call only. */
    ac_store_result (*publish)(void *ctx, uint64_t old, const ac_ledger_image *next,
                               const ac_ledger_receipt *receipt);
} ac_ledger_config;

/* Create requires independently established absence (publish expects 0).
 * Never fall back to creation on missing, stale or corrupt existing data.
 * Reload validates the recovered bytes against an independent anchor and
 * checkpoints a changed clock before permitting access. */
ac_ledger_rc ac_ledger_create(const ac_ledger_config *cfg, ac_ledger **out);
ac_ledger_rc ac_ledger_reload(const ac_ledger_config *cfg, const unsigned char *bytes, size_t n,
                              const ac_ledger_anchor *trusted, ac_ledger **out);
void ac_ledger_close(ac_ledger **ledger);
ac_ledger_rc ac_ledger_tick(ac_ledger *ledger);

/* Fresh authorization on every call. Query via ADMIN_QUERY, internal
 * preauth via LOCAL_FINAL. A restricted view blocks affected authentication.
 * Only ADMIN_CLEAR and LOCAL_FINAL may apply their own operation. None of
 * these return values authorize access or attest to credential validity. */
ac_ledger_rc ac_ledger_query(ac_ledger *ledger, const ac_exec_intent *intent, ac_fail_view *out);
ac_ledger_rc ac_ledger_apply(ac_ledger *ledger, const ac_exec_intent *intent);

/* Additional domain constraints for the private command adapter. These can
 * only restrict independently sampled grants. Both admin UIDs must be zero.
 * The domain grant ID and the local grant serial share one trusted namespace. */
typedef struct {
    ac_owner owner;
    uint64_t epoch, config, credential, runtime;
    uint64_t grant, service, session, observed, until;
    uint32_t uid, rgid, egid;
    uint8_t disabled, marked;
} ac_ledger_scope;
ac_ledger_rc ac_ledger_admin(ac_ledger *ledger, const ac_exec_intent *intent,
                             const ac_ledger_scope *scope, ac_fail_view *out);

#endif
