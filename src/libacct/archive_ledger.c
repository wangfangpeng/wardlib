#include "archive_ledger.h"
#include "archive_book.h"

typedef struct {
    acct_domain *domain;
    acct_ledger_source source;
    const ac_exec_intent *intent;
    ac_fail_view *query;
    ac_fail_view result;
    ac_failure_effect effect;
    ac_ledger_rc status;
    ac_fail_time now;
    ac_archive_book *candidate;
    ac_book_row *row;
    acct_id prior;
    int init, full, changed;
} attempt;

static int same_owner(ac_owner a, ac_owner b)
{
    return a.domain.root == b.domain.root && a.domain.ns == b.domain.ns &&
           a.domain.id == b.domain.id && a.serial == b.serial && a.account == b.account;
}

static ac_exec_lookup clock_sample(void *ctx, ac_fail_time *out)
{
    const attempt *a = ctx;
    *out = a->now;
    return AC_EX_FOUND;
}

static ac_exec_lookup grant(void *ctx, uint64_t request, ac_exec_grant *out)
{
    const attempt *a = ctx;
    return a->source.grant(a->source.ctx, request, out);
}

static ac_exec_lookup observe(void *ctx, uint64_t request, ac_exec_sample *out,
                              ac_ledger_event *event)
{
    const attempt *a = ctx;
    ac_exec_lookup rc = a->source.observe(a->source.ctx, request, out, event);
    if (rc != AC_EX_FOUND)
        return rc;
    if (event->now.boot != a->now.boot || event->now.mono < a->now.mono)
        return AC_EX_ABSENT;
    const ac_id_map *map = &a->domain->current->ids;
    for (size_t i = 0; i < map->count; ++i)
        if (!map->rows[i].uid && same_owner(map->rows[i].owner, out->current.actor.actor))
            return AC_EX_FOUND;
    return AC_EX_ABSENT;
}

static ac_exec_lookup receipt(void *ctx, uint64_t request, uint64_t operation_id,
                              ac_ledger_receipt *out)
{
    attempt *a = ctx;
    const ac_book_entry *e =
        ac_book_lookup(a->candidate, a->source.owner, a->now.boot, request, operation_id);
    if (!e)
        return AC_EX_ABSENT;
    *out = e->key;
    a->prior = (acct_id){a->source.owner.domain,
                         {a->source.owner.domain.id, e->operation_id},
                         e->request,
                         ACCT_FAILURES};
    return AC_EX_FOUND;
}

/* The ledger is a private single-use reducer over an unpublished candidate.
 * Its local CAS cannot publish a result to a caller. Only the enclosing
 * domain commit can do that, once with the receipt, audit and outbox. */
static ac_store_result stage(void *ctx, uint64_t old, const ac_ledger_image *next,
                             const ac_ledger_receipt *key)
{
    attempt *a = ctx;
    ac_archive_book *book = a->candidate;
    if (a->row->anchor.generation != old)
        return AC_STORE_UNCERTAIN;
    if (key) {
        if (book->used == AC_BOOK_RECEIPTS) {
            a->full = 1;
            return AC_STORE_UNCHANGED;
        }
        book->entries[book->used++] =
            (ac_book_entry){book->version, a->domain->tx.issued + 1, a->effect.request, *key};
    }
    a->row->anchor = (ac_ledger_anchor){old + 1, *next};
    a->row->image = *next;
    a->changed = 1;
    return AC_STORE_DURABLE;
}

static ac_ledger_rc reduce(attempt *a, const ac_id_snapshot *subject, const acct_execution *who,
                           uint64_t epoch)
{
    if (!same_owner(a->source.owner, subject->target.owner) || who->now < a->source.boot_floor)
        return AC_LEDGER_DENIED;
    if (a->source.clock(a->source.ctx, &a->now) != AC_EX_FOUND)
        return AC_LEDGER_IO;
    uint64_t observed = who->now - a->source.boot_floor;
    uint64_t until = (a->effect.until ? a->effect.until : who->expires) - a->source.boot_floor;
    if (a->now.mono < observed || a->now.mono >= until)
        return AC_LEDGER_DENIED;
    const ac_id_map *map = &a->domain->current->ids;
    size_t index = 0;
    while (index < map->count && !same_owner(map->rows[index].owner, a->source.owner))
        ++index;
    if (index == map->count)
        return AC_LEDGER_RECOVERY;
    ac_archive_book *books = ac_archive_books(a->domain);
    a->candidate = &books[1u - (epoch & 1u)];
    *a->candidate = books[epoch & 1u];
    a->candidate->version = epoch + 1;
    a->row = &a->candidate->rows[index];
    if (a->init == !!a->row->anchor.generation)
        return AC_LEDGER_CONFLICT;
    ac_fail_target target = ac_book_target(&subject->target, subject->version);
    ac_ledger_config cfg = {.ctx = a,
                            .owner = target,
                            .policy = a->source.policy,
                            .clock = clock_sample,
                            .grant = grant,
                            .observe = observe,
                            .receipt = receipt,
                            .publish = stage};
    if (!a->intent) {
        ac_ledger *service = NULL;
        ac_ledger_rc status = a->init ? ac_ledger_create(&cfg, &service)
                                      : ac_ledger_reload(&cfg, a->row->image.data, AC_LEDGER_BYTES,
                                                         &a->row->anchor, &service);
        ac_ledger_close(&service);
        return status;
    }
    ac_ledger_scope scope = {.owner = target.owner,
                             .epoch = epoch,
                             .config = target.config,
                             .credential = target.credential,
                             .runtime = target.binding,
                             .grant = who->grant,
                             .service = who->service,
                             .session = who->session,
                             .observed = observed,
                             .until = until,
                             .uid = target.uid,
                             .rgid = who->real_gid,
                             .egid = who->effective_gid,
                             .disabled = target.disabled,
                             .marked = target.marked};
    return ac_ledger_execute(&cfg, &a->row->image, &a->row->anchor, a->intent, &scope,
                             a->query ? &a->result : NULL);
}

static acct_rc visit(void *ctx, const ac_id_snapshot *subject, const acct_execution *who,
                     uint64_t epoch)
{
    attempt *a = ctx;
    a->status = reduce(a, subject, who, epoch);
    if (a->full)
        a->status = AC_LEDGER_LIMIT;
    if (a->status == AC_LEDGER_OK && a->changed) {
        if (!a->effect.request)
            return ACCT_INVALID;
        if (epoch == UINT64_MAX)
            return ACCT_LIMIT;
        a->effect.write = 1;
    }
    return ACCT_OK;
}

static ac_ledger_rc translate(acct_rc rc)
{
    switch (rc) {
    case ACCT_INVALID:
        return AC_LEDGER_INVALID;
    case ACCT_LIMIT:
        return AC_LEDGER_LIMIT;
    case ACCT_CONFLICT:
        return AC_LEDGER_CONFLICT;
    case ACCT_RECOVERY:
    case ACCT_UNKNOWN:
        return AC_LEDGER_RECOVERY;
    case ACCT_BUSY:
    case ACCT_IO:
        return AC_LEDGER_IO;
    default:
        return AC_LEDGER_DENIED;
    }
}

ac_ledger_rc ac_archive_bound(acct_domain *domain, const ac_id_snapshot *subject,
                              const acct_execution *who, uint64_t epoch,
                              const acct_ledger_source *source, const ac_exec_intent *intent,
                              ac_failure_effect *effect, ac_fail_view *query, acct_id *prior)
{
    attempt a = {
        .domain = domain, .source = *source, .intent = intent, .query = query, .effect = *effect};
    acct_rc rc = visit(&a, subject, who, epoch);
    if (rc)
        return translate(rc);
    *effect = a.effect;
    *prior = a.prior;
    if (query)
        *query = a.result;
    return a.status;
}

static ac_ledger_rc execute(acct_domain *domain, const acct_view *view, ac_span name,
                            const acct_ledger_source *source, const ac_exec_intent *intent,
                            uint64_t request, ac_fail_view *query, acct_id *id, int init)
{
    if (query)
        *query = (ac_fail_view){0};
    if (!id)
        return AC_LEDGER_INVALID;
    *id = (acct_id){0};
    if (!source || !source->clock || !source->grant || !source->observe || (!intent && query))
        return AC_LEDGER_INVALID;
    attempt a = {.domain = domain,
                 .source = *source,
                 .intent = intent,
                 .query = query,
                 .effect = {.request = request},
                 .init = init};
    acct_rc rc = acct_domain_visit(domain, view, name, &a, visit, &a.effect);
    *id = a.effect.id;
    if (rc)
        return id->number.number ? AC_LEDGER_RECOVERY : translate(rc);
    if (a.status == AC_LEDGER_REPEATED)
        *id = a.prior;
    if (a.status == AC_LEDGER_OK && query)
        *query = a.result;
    return a.status;
}

ac_ledger_rc acct_archive_ledger_init(acct_domain *domain, const acct_view *view, ac_span name,
                                      const acct_ledger_source *source, uint64_t request,
                                      acct_id *id)
{
    return execute(domain, view, name, source, NULL, request, NULL, id, 1);
}

ac_ledger_rc acct_archive_ledger(acct_domain *domain, const acct_view *view, ac_span name,
                                 const acct_ledger_source *source, const ac_exec_intent *intent,
                                 uint64_t request, ac_fail_view *query, acct_id *id)
{
    return execute(domain, view, name, source, intent, request, query, id, 0);
}
