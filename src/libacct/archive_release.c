#include "archive_release.h"
#include "archive_peer_internal.h"

typedef struct {
    ac_release_record record;
    ac_archive_home_access access;
    uint64_t until;
    ac_archive_release_result *out;
} request;

static int verified(request *r, acct_domain *d, acct_execution *who)
{
    ac_release_record *record = &r->record;
    ac_home_job job;
    uint64_t completion;
    return ac_archive_done(d, who, record->original, &r->access, &job, &completion) &&
           job.subject.account == record->owner.account &&
           job.subject.serial == record->owner.serial && job.ticket == record->ticket &&
           completion == record->completion && who->now < r->until;
}

static acct_rc prepare(void *ctx, acct_domain *d, const acct_execution *who, acct_id id,
                       const ac_image *candidate, uint64_t *ticket)
{
    request *r = ctx;
    acct_execution current = *who;
    (void)candidate;
    if (!ac_home_same_id(r->record.id, id) || !verified(r, d, &current))
        return ACCT_DENIED;
    *ticket = r->record.ticket;
    return ACCT_OK;
}

static int verify(void *ctx, acct_domain *d)
{
    request *r = ctx;
    acct_execution current = {0};
    if (d->cfg.current(d->cfg.context, &current) || current.role != ACCT_ADMIN ||
        current.real_uid || current.effective_uid || current.now < d->store.now)
        return 0;
    return verified(r, d, &current);
}

/* A retired ticket is a receipt, never a fresh authorization. The physical
 * tree may already have moved or been removed. A different request cannot
 * consume the same ticket, even after normal receipt retention has elapsed. */
static acct_rc repeated(request *r, acct_domain *d, acct_execution *who,
                        const ac_release_record *prior)
{
    if (r->record.id.request != prior->id.request || r->access.ticket != prior->ticket ||
        !ac_home_same_id(r->record.original, prior->original))
        return ACCT_CONFLICT;
    if (who->grant != prior->actor || who->session != prior->session ||
        who->service != prior->service ||
        acct_refresh(d, who, (acct_deadline){r->access.issued, r->until}))
        return ACCT_DENIED;
    ac_tx_result receipt = {prior->id.number, AC_TX_NEW, prior->epoch, 0};
    for (size_t i = 0; i < AC_TX_SLOTS; i++)
        if (d->tx.slots[i].result.id.number == prior->id.number.number)
            receipt.pending = d->tx.slots[i].result.pending;
    *r->out = (ac_archive_release_result){prior->id, receipt, 1};
    return ACCT_OK;
}

static acct_rc release(acct_domain *d, acct_execution *who, void *ctx)
{
    request *r = ctx;
    ac_release_record *record = &r->record;
    if (!ac_home_authority(&r->access, record->original, who, AC_HOME_RELEASE) ||
        !r->access.ticket || r->until > r->access.expires || r->until <= who->now)
        return ACCT_DENIED;
    const ac_release_record *retired = acct_by_ticket(d, r->access.ticket);
    if (retired)
        return repeated(r, d, who, retired);
    ac_home_job job;
    if (!ac_archive_done(d, who, record->original, &r->access, &job, &record->completion))
        return ACCT_CONFLICT;
    for (size_t k = 0; k < AC_TX_SLOTS; k++)
        if (d->tx.slots[k].result.id.number == record->original.number.number)
            record->transfer = (ac_transfer)(d->ops[k].event.changed_tables >> ACCT_HOME_SHIFT);
    if (record->transfer == AC_MOVE_COPY && r->until > ac_archive_companion(d)->authority.expires)
        return ACCT_DENIED;
    record->owner = job.subject;
    record->ticket = job.ticket;
    record->actor = who->grant;
    record->session = who->session;
    record->service = who->service;
    const ac_creation_hook participant = {r, prepare, verify, AC_INSTALL, NULL};
    acct_rc rc = acct_commit_release(d, who, record, &participant, r->until, &r->out->receipt);
    if (record->id.number.number)
        r->out->id = record->id;
    return rc;
}

acct_rc acct_archive_home_release(acct_domain *d, acct_id original,
                                  const ac_archive_home_access *access, uint64_t number,
                                  uint64_t until, ac_archive_release_result *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_archive_release_result){0};
    if (!d || !access || !number || !until || !original.number.number)
        return ACCT_INVALID;
    request r = {.record = {.original = original, .id = {.request = number}},
                 .access = *access,
                 .until = until,
                 .out = out};
    return acct_locked(d, &r, release);
}
