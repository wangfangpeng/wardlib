#ifndef WARD_ACCT_BATCH_H
#define WARD_ACCT_BATCH_H

#include "credential.h"
#include "domain.h"

/* Private non-PAM management batch. Inputs are borrowed, immutable and never
 * retained. Caller is responsible for erasing the original input. Each name
 * must resolve to a different local account in the same captured epoch. */
typedef struct {
    ac_span name, value;
} ac_batch_item;

typedef struct {
    void *ctx;
    /* Independently authorized monitor, NOT a grant synthesized from the
     * arguments. Supplies pinned quality, provider and current policy view
     * (including grant and clock). Only a memory domain accepts the monitor
     * lock bit. Archive batches derive it from the transaction snapshot.
     * Identity, actor, operation and
     * data columns are always supplied by the domain. Recalled with the lock
     * held, so this may neither block nor call the domain. Keep all provider
     * and rule publications pinned through the entire atomic update. */
    acct_rc (*resolve)(void *ctx, const acct_execution *who, const acct_id *id,
                       const ac_id_snapshot *target, ac_credential_source *out);
} ac_batch_monitor;
typedef struct {
    size_t failed; /* 1-based ordinal, zero for success or global error */
    ac_cred_rc reason;
    ac_tx_result receipt;
} ac_batch_result;

/* Requires an issued ACCT_ACCOUNTS operation and its write snapshot. Once admitted, even a row
 * validation failure consumes the attempt. Invalid call arguments or a
 * count outside 1..ACCT_BATCH_MAX are rejected before admission. Cancel the reservation by its
 * original ID or resolve by receipt, never rerun this function on an uncertain outcome. */
acct_rc acct_batch_update(acct_domain *domain, const acct_view *snapshot,
                          const ac_batch_monitor *monitor, const ac_batch_item *items, size_t count,
                          ac_batch_result *out);
#endif
