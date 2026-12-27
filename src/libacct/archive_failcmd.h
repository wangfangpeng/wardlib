#ifndef WARD_ACCT_ARCHIVE_FAILCMD_H
#define WARD_ACCT_ARCHIVE_FAILCMD_H

#include "archive_ledger.h"
#include "dispatch.h"

/* A trusted local index resolves a preissued ticket, not a caller-selected
 * ledger or policy. The independent monotone domain_request is used only
 * if a new reset actually commits. No callback may re-enter the domain. */
typedef struct {
    acct_domain *domain;
    void *context;
    acct_rc (*resolve)(void *context, ac_owner owner, uint64_t ticket, acct_ledger_source *source,
                       uint64_t *operation, uint64_t *domain_request);
} ac_archive_failcmd;

/* Use as the archive profile.failure handler only. Both grant checks
 * enforce the exact command deadline. The issued reset ID survives
 * uncertain returns for acct_lookup after close and reopen. */
acct_rc ac_archive_failcmd_run(void *context, const acct_view *view,
                               const ac_dispatch_failure *call, ac_fail_view *out);
#endif
