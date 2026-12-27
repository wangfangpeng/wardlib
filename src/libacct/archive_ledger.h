#ifndef WARD_ACCT_ARCHIVE_LEDGER_H
#define WARD_ACCT_ARCHIVE_LEDGER_H

#include "archive.h"
#include "ledger.h"

/* Trusted HOST monitor. boot_floor maps the current boot's monotone
 * seconds to the nondecreasing domain clock. The grant runtime and ticket
 * binding use the identity map epoch: account edits invalidate stale
 * tickets, concurrent failure reports do not. The three local providers
 * must not block, reenter or modify the account domain. Never pass values
 * obtained from application input or real accounts to this fixture. */
typedef struct {
    void *ctx;
    ac_owner owner;
    ac_fail_policy policy;
    uint64_t boot_floor;
    ac_exec_lookup (*clock)(void *ctx, ac_fail_time *time);
    ac_exec_lookup (*grant)(void *ctx, uint64_t request, ac_exec_grant *grant);
    ac_exec_lookup (*observe)(void *ctx, uint64_t request, ac_exec_sample *sample,
                              ac_ledger_event *event);
} acct_ledger_source;

/* ADMIN only. Initialization requires a confirmed empty owner slot.
 * A NULL intent to acct_archive_ledger checkpoints an existing owner
 * (including a trusted boot transition). Otherwise a non-NULL query
 * requests a read-only view. Only a local finalizer or admin clear can
 * settle. Neither the results nor the views grant access.
 *
 * Use a fresh read snapshot. request is a separate monotone domain number,
 * consumed only for an actual write. id is set once reserved. On recovery
 * close, reopen and resolve the original id or replay the bound ticket
 * with fresh authorization. A repeated result never commits a new epoch.
 * The HOST fixture models temporary state by boot generation, not tmpfs. */
ac_ledger_rc acct_archive_ledger_init(acct_domain *domain, const acct_view *view, ac_span name,
                                      const acct_ledger_source *source, uint64_t request,
                                      acct_id *id);
ac_ledger_rc acct_archive_ledger(acct_domain *domain, const acct_view *view, ac_span name,
                                 const acct_ledger_source *source, const ac_exec_intent *intent,
                                 uint64_t request, ac_fail_view *query, acct_id *id);
#endif
