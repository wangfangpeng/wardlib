#ifndef WARD_ACCT_FAILCMD_H
#define WARD_ACCT_FAILCMD_H

#include "dispatch.h"
#include "ledger.h"

/* Private trusted dispatch context. Bind to exactly one synthetic domain.
 * Resolve previously issued IDs, without provisioning missing identities or
 * ledger records. All providers run under the domain lock and must be local,
 * bounded and non-reentrant. The ledger and its providers must outlive the
 * call, and must never call back into the domain. */
typedef struct {
    acct_domain *domain;
    void *context;
    acct_rc (*resolve)(void *context, ac_owner owner, uint64_t request, ac_ledger **ledger,
                       uint64_t *operation);
} ac_failcmd;

/* Shared status mapping for the in-memory and archive command adapters. */
acct_rc ac_failcmd_status(ac_ledger_rc rc);

/* For ac_dispatch_profile.failure only. On query, return the authorized
 * view. On clear, an empty result accompanies a confirmed or already applied
 * operation. Never infer a post-clear lock state from this empty result. */
acct_rc ac_failcmd_run(void *context, const acct_view *view, const ac_dispatch_failure *call,
                       ac_fail_view *out);

#endif
