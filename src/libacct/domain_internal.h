#ifndef WARD_ACCT_DOMAIN_INTERNAL_H
#define WARD_ACCT_DOMAIN_INTERNAL_H

#include "dispatch.h"

typedef enum { AC_INSTALL, AC_MOVE, AC_REMOVE_HOME, AC_REMOVE_MOVED, AC_MOVE_COPY } ac_transfer;

/* A copied home has a live owner and an isolated source. Unlike deletion
 * only the latter is eligible for separately authorized retirement. */
static inline int ac_transfer_removes(ac_transfer kind)
{
    return kind == AC_REMOVE_HOME || kind == AC_REMOVE_MOVED;
}

static inline int ac_transfer_quarantines(ac_transfer kind)
{
    return ac_transfer_removes(kind) || kind == AC_MOVE_COPY;
}

/* Transfer source retained in the journal, including the deletion
 * tombstone. No current account or directory name can substitute for it. */
typedef struct {
    uint64_t previous, serial, account, parent, inode, uid, gid;
} ac_transfer_source;

/* Trusted HOST creation participant. Called on the resolved account
 * candidate, under the domain lock, before any account decision. */
typedef struct {
    void *context;
    acct_rc (*prepare)(void *context, acct_domain *d, const acct_execution *who, acct_id id,
                       const ac_image *candidate, uint64_t *ticket);
    int (*verify)(void *context, acct_domain *d);
    ac_transfer transfer;
    const ac_transfer_source *source;
} ac_creation_hook;
acct_rc acct_apply_checked(acct_domain *d, acct_plan **plan, ac_tx_result *out,
                           const ac_creation_hook *hook);
acct_rc ac_dispatch_checked(const ac_dispatch_profile *profile, const ac_span *argv, size_t argc,
                            uint64_t request, uint64_t until, ac_dispatch_result *out,
                            const ac_creation_hook *hook);

/* Validates projected masks, implicit edits and provisioning policy
 * without opening a view or reserving a number in a missing fixture. */
acct_rc ac_dispatch_permitted(const ac_dispatch_profile *profile, const ac_cmd_request *request,
                              const ac_cmd_binding *binding);
uint64_t acct_selected_day(const acct_domain *d);

/* Calculate a private import's candidate in the authorized, immutable index.
 * No ordinary edit ID, plan or live archive handle is accepted as authority. */
acct_rc ac_dispatch_import_create(const ac_dispatch_profile *profile, const ac_scratch *index,
                                  const ac_span *argv, size_t argc, const ac_image *src,
                                  ac_image *dest);

/* For the group CLI only. These three spellings are rejected as
 * executable edits. Probe their member value using an ADMIN write view. */
acct_rc ac_dispatch_group_member_probe(const ac_dispatch_profile *profile, ac_span target,
                                       ac_span member, int append, uint64_t request, uint64_t until,
                                       ac_dispatch_result *out);

/* The backend binds the archive failure route and supplies a captured
 * failure snapshot to the private batch policy adapter. */
int acct_archive_creation_required(const acct_domain *d);
int acct_failure_route(const acct_domain *d, ac_failure_handler handler);
acct_rc acct_failure_state(const acct_view *v, size_t index, const ac_fail_state **out);

/* Trusted administrative replacement only. Each change has no old plaintext.
 * A different path must bind its own audit reason. Never expose to command handlers
 * or external callers. Prepare can do expensive work on an immutable snapshot
 * without holding the lock. Finish must be bounded, non-reentrant and use only
 * trusted pinned sources. It can modify the disposable candidate only. */
typedef acct_rc (*acct_transform)(void *ctx, const ac_image *image, const acct_execution *who,
                                  const acct_id *id, ac_image *candidate);
acct_rc acct_protected_update(acct_domain *d, const acct_view *v, const ac_span *names,
                              size_t count, void *ctx, acct_transform prepare,
                              acct_transform finish, ac_tx_result *out);

/* Domain-clock lower bound and earliest operation-specific expiry,
 * populated by the archive batch adapter before the final authorization. */
typedef struct {
    uint64_t observed, until;
} acct_deadline;
acct_rc acct_checked_update(acct_domain *d, const acct_view *v, const ac_span *names, size_t count,
                            void *ctx, acct_transform prepare, acct_transform finish,
                            const acct_deadline *limits, ac_tx_result *out);

/* Trusted visitor must not reenter the domain. Lock order is domain, then
 * ledger. Pointers are borrowed through the duration of a single call. */
typedef acct_rc (*acct_subject_visit)(void *ctx, const ac_id_snapshot *subject,
                                      const acct_execution *who, uint64_t epoch);
acct_rc acct_bound_subject(acct_domain *d, const acct_view *v, ac_span name, void *ctx,
                           acct_subject_visit visit);

/* Preflight can inspect a separately pinned synthetic source only under a
 * migration-specific grant. A new epoch revokes the snapshot. */
acct_rc acct_migration_check(const acct_view *v, ac_domain key);
acct_rc acct_migration_ids(const acct_view *v, ac_domain key, ac_id_map *out);
/* Borrowed names from this immutable ADMIN write view. The executor
 * renews the grant on any change to allocation rules or reservations. */
acct_rc acct_write_index(const acct_view *v, uint64_t grant, ac_scratch *out);
/* Consume an unused group reservation only for a unique, unchanged group.
 * Caller pins the target and validates the operation-specific profile first.
 * The flag is retained in the same HOST operation slot as the receipt. */
acct_rc acct_group_unchanged(const acct_view *v, uint64_t grant, ac_span name, uint32_t gid,
                             ac_tx_result *out);
acct_rc acct_lookup_edit(acct_domain *d, acct_id id, ac_tx_result *out, int *unchanged);
/* An operation-local reason is never saved for lookup. A caller may
 * publish it only if this cancellation confirmed the original write view. */
acct_rc acct_prepare_detail(acct_domain *d, const acct_view *v, const ac_change *batch,
                            size_t count, acct_plan **out, ac_group_error *error);
acct_rc acct_cancel_group_edit(const acct_view *v, int prepared, ac_tx_result *out, int *confirmed);
/* A single explicitly scoped transaction for paired table ordering. */
acct_rc acct_prepare_sort(acct_domain *d, const acct_view *v, acct_plan **out);
#endif
