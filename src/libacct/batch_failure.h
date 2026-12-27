#ifndef WARD_ACCT_BATCH_FAILURE_H
#define WARD_ACCT_BATCH_FAILURE_H

#include "batch.h"
#include "domain_internal.h"

/* One clock across all rows and phases. Recheck uses a fresh clock
 * sample and the very same immutable generation. No nested domain lock. */
typedef struct {
    uint64_t boot, floor, revision[AC_ROWS];
    acct_deadline limits;
} ac_batch_clock;

acct_rc ac_batch_failure(const acct_view *snapshot, size_t index, const ac_id_snapshot *subject,
                         const acct_execution *who, ac_credential_source *src,
                         ac_batch_clock *clock);
#endif
