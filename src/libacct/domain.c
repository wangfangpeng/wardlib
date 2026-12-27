#include "domain_internal.h"
#include "domain_state.h"
#include "age_display.h"
#include "sort.h"
#include "ward_common.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    uint32_t uid, primary;
    size_t length;
    char name[AC_ID_NAME_MAX];
} summary_row;
struct acct_view {
    acct_domain *domain;
    acct_execution who;
    acct_id id;
    uint64_t epoch;
    size_t users, groups;
    summary_row rows[AC_ROWS];
    ac_image *image;
    ac_fail_state *failures;
    ac_id_map checkpoint;
};
struct acct_plan {
    const acct_domain *domain;
    acct_execution who;
    acct_id id;
    uint64_t epoch;
    size_t count, old_skipped, exceptions;
    ac_image *candidate;
    const ac_creation_hook *hook;
};

static void discard(void *data, size_t n)
{
    if (data) {
        ward_block_t b = {data, n};
        (void)ward_free_zero(&b);
    }
}

static acct_rc from_image(ac_id_result r)
{
    switch (r) {
    case AC_ID_OK:
        return ACCT_OK;
    case AC_ID_ARGUMENT:
        return ACCT_INVALID;
    case AC_ID_LIMIT:
        return ACCT_LIMIT;
    case AC_ID_PROTECTED:
        return ACCT_DENIED;
    case AC_ID_MISSING:
        return ACCT_NOT_FOUND;
    case AC_ID_CONFLICT:
    case AC_ID_DUPLICATE:
        return ACCT_CONFLICT;
    default:
        return ACCT_FORMAT;
    }
}

static acct_rc from_tx(ac_tx_rc r)
{
    switch (r) {
    case AC_TX_OK:
        return ACCT_OK;
    case AC_TX_INVALID:
        return ACCT_INVALID;
    case AC_TX_LIMIT:
        return ACCT_LIMIT;
    case AC_TX_BUSY:
        return ACCT_BUSY;
    case AC_TX_CONFLICT:
        return ACCT_CONFLICT;
    case AC_TX_UNKNOWN:
        return ACCT_UNKNOWN;
    default:
        return ACCT_RECOVERY;
    }
}

static ac_tx_rc read_state(void *p, ac_tx_state *out)
{
    acct_domain *d = p;
    if (d->check && !d->check(d))
        return AC_TX_MAINTENANCE;
    *out = d->tx;
    return AC_TX_OK;
}

/* All fallible allocation happens before a transaction starts. Only EPOCH
 * publishes the fully prepared image. Never expose individually replaced rows. */
static ac_tx_rc record_state(void *p, ac_tx_step step, size_t index, const ac_tx_state *next)
{
    acct_domain *d = p;
    if (step == AC_TX_EPOCH &&
        (!d->staged || index >= AC_TX_SLOTS || next->epoch != d->tx.epoch + 1))
        return AC_TX_MAINTENANCE;
    ac_tx_state publication;
    if (step == AC_TX_PUBLISH &&
        (d->selection || d->creation || acct_marker_scope(next->log.owner.scope))) {
        if (index >= AC_TX_SLOTS || (d->creation && !d->creation->verify(d->creation->context, d)))
            return AC_TX_RESTRICT;
        acct_execution who = d->ops[index].issuer;
        if (acct_refresh(d, &who, (acct_deadline){d->store.now, d->tx.slots[index].until}))
            return AC_TX_RESTRICT;
        publication = *next;
        publication.checkpoint = who.now;
        next = &publication;
    }
    if (step == AC_TX_RESERVE) {
        if (!d->issuing || index >= AC_TX_SLOTS)
            return AC_TX_MAINTENANCE;
        d->ops[index] =
            (operation){.issuer = *d->issuing,
                        .selected = d->selection && next->slots[index].owner.scope <= ACCT_MIXED};
    }
    if (step == AC_TX_RECEIPT && index < AC_TX_SLOTS)
        d->ops[index].selected = 0;
    if (step == AC_TX_RECEIPT && index < AC_TX_SLOTS && d->unchanged_slot == index + 1 &&
        next->slots[index].result.outcome == AC_TX_OLD)
        d->ops[index].unchanged = 1;
    if (d->save) {
        ac_tx_rc rc = d->save(d, step, next);
        if (rc)
            return rc;
    }
    if (step == AC_TX_PUBLISH && d->releasing) {
        if (d->released.epoch)
            d->prior[d->retired++] = d->released;
        d->released = *d->releasing;
    }
    if (step == AC_TX_EPOCH) {
        discard(d->previous, sizeof(*d->previous));
        d->previous = d->current;
        d->current = d->staged;
        d->staged = NULL;
        d->checkpoint = d->current->ids;
    }
    d->tx = *next;
    return AC_TX_OK;
}

static int same_actor(const acct_execution *a, const acct_execution *b)
{
    return a->grant == b->grant && a->session == b->session && a->service == b->service &&
           a->expires == b->expires && a->role == b->role && a->real_uid == b->real_uid &&
           a->effective_uid == b->effective_uid && a->real_gid == b->real_gid &&
           a->effective_gid == b->effective_gid && b->now >= a->now;
}

static acct_rc leave(acct_domain *d, acct_rc rc)
{
    return pthread_mutex_unlock(&d->mutex) ? ACCT_IO : rc;
}

static acct_rc selected(acct_domain *d, const acct_execution *now)
{
    const ac_domain_selection *s = d->selection;
    if (!s)
        return ACCT_OK;
    if (!same_actor(&s->issuer, now) || now->now >= s->until)
        return ACCT_DENIED;
    return s->verify(s->context, d, now);
}

static acct_rc enter_for(acct_domain *d, acct_role role, acct_execution *now, uint64_t receipt)
{
    if (!d)
        return ACCT_INVALID;
    if (d->process != getpid())
        return ACCT_DENIED;
    if (pthread_mutex_lock(&d->mutex))
        return ACCT_IO;
    if (d->check && !d->check(d))
        return leave(d, ACCT_RECOVERY);
    if (d->selection && d->selection->delivering && (!receipt || receipt != d->selection->request))
        return leave(d, ACCT_DENIED);
    *now = (acct_execution){0};
    acct_rc rc = d->cfg.current(d->cfg.context, now);
    if (rc != ACCT_OK)
        return leave(d, rc);
    if (!now->grant || !now->session || !now->service || now->now >= now->expires ||
        now->real_uid == UINT32_MAX || now->effective_uid == UINT32_MAX ||
        now->real_gid == UINT32_MAX || now->effective_gid == UINT32_MAX ||
        (now->role != role &&
         !(role == ACCT_INSPECT && (now->role == ACCT_ADMIN || now->role == ACCT_MIGRATE))) ||
        ((now->role == ACCT_ADMIN || now->role == ACCT_MIGRATE) &&
         (now->real_uid || now->effective_uid)) ||
        (role == ACCT_DELIVER && (!now->recipient || (now->recipient & (now->recipient - 1)) ||
                                  !(now->recipient & d->cfg.recipients))))
        return leave(d, ACCT_DENIED);
    if (d->store.now > now->now)
        return leave(d, ACCT_RECOVERY);
    rc = selected(d, now);
    if (rc)
        return leave(d, rc);
    d->store.now = now->now;
    return ACCT_OK;
}

static acct_rc enter(acct_domain *d, acct_role role, acct_execution *now)
{
    return enter_for(d, role, now, 0);
}

uint64_t acct_selected_day(const acct_domain *d)
{
    return d->selection ? d->selection->day : 0;
}

size_t acct_releases(const acct_domain *d)
{
    return d->retired + (d->released.epoch != 0);
}

const ac_release_record *acct_released(const acct_domain *d, size_t index)
{
    return index < d->retired ? &d->prior[index] : &d->released;
}

const ac_release_record *acct_by_ticket(const acct_domain *d, uint64_t ticket)
{
    for (size_t i = 0; i < acct_releases(d); i++)
        if (acct_released(d, i)->ticket == ticket)
            return acct_released(d, i);
    return NULL;
}

int acct_held(const acct_domain *d)
{
    for (size_t i = 0; i < AC_TX_SLOTS; ++i)
        if (d->tx.slots[i].result.outcome == AC_TX_NEW &&
            (d->ops[i].event.changed_tables & ACCT_HOME_BIT) &&
            !acct_by_ticket(d, d->ops[i].ticket))
            return 1;
    return 0;
}

acct_rc acct_locked(acct_domain *d, void *context, acct_maintenance run)
{
    acct_execution who;
    acct_rc rc = enter(d, ACCT_ADMIN, &who);
    if (rc)
        return rc;
    if (!d->archive || !d->save || d->staged || !d->tx.page || d->tx.log.area != AC_TX_IDLE)
        return leave(d, ACCT_RECOVERY);
    return leave(d, run(d, &who, context));
}

acct_rc acct_domain_authorize(acct_domain *d)
{
    acct_execution who;
    acct_rc rc = enter(d, ACCT_ADMIN, &who);
    return rc ? rc : leave(d, ACCT_OK);
}

acct_rc acct_domain_new(const acct_config *cfg, acct_domain **out)
{
    if (!out)
        return ACCT_INVALID;
    *out = NULL;
    if (!cfg || !cfg->current || !cfg->retention || !cfg->key.id || !cfg->key.ns ||
        !cfg->key.root || (unsigned)cfg->split > 1 || (unsigned)cfg->gshadow > 1)
        return ACCT_INVALID;
    acct_domain *d = calloc(1, sizeof(*d));
    if (!d)
        return ACCT_LIMIT;
    d->current = calloc(1, sizeof(*d->current));
    acct_rc rc = d->current ? ACCT_OK : ACCT_LIMIT;
    if (!rc && pthread_mutex_init(&d->mutex, NULL))
        rc = ACCT_IO;
    if (rc) {
        discard(d->current, sizeof(*d->current));
        discard(d, sizeof(*d));
        return rc;
    }
    d->process = getpid();
    d->cfg = *cfg;
    d->tx.domain = cfg->key;
    d->tx.page = d->tx.epoch = 1;
    for (size_t i = 1; i < AC_TX_END; ++i)
        d->tx.images[i] = (ac_tx_image){cfg->key.root, 1};
    d->store = (ac_tx_store){.context = d,
                             .domain = cfg->key,
                             .retention = cfg->retention,
                             .read = read_state,
                             .persist = record_state};
    *out = d;
    return ACCT_OK;
}

acct_rc acct_open(const acct_config *cfg, const ac_span files[AC_TABLES], acct_domain **out)
{
    if (!out)
        return ACCT_INVALID;
    *out = NULL;
    if (!files)
        return ACCT_INVALID;
    acct_rc rc = acct_domain_new(cfg, out);
    if (rc)
        return rc;
    acct_domain *d = *out;
    ac_scratch scratch;
    rc = from_image(
        ac_image_import(d->current, cfg->key, files, cfg->gshadow, cfg->split, &scratch));
    (void)ward_memzero(&scratch, sizeof(scratch));
    if (rc)
        acct_close(out);
    else
        d->checkpoint = d->current->ids;
    return rc;
}

void acct_close(acct_domain **domain)
{
    if (!domain || !*domain)
        return;
    acct_domain *d = *domain;
    if (d->detach && d->detach(d) == ACCT_DENIED)
        return;
    *domain = NULL;
    if (d->process == getpid())
        (void)pthread_mutex_destroy(&d->mutex);
    discard(d->staged, sizeof(*d->staged));
    discard(d->previous, sizeof(*d->previous));
    discard(d->current, sizeof(*d->current));
    discard(d, sizeof(*d));
}

static ac_tx_request binding(const acct_domain *d, const acct_execution *who, acct_id id)
{
    return (ac_tx_request){d->cfg.key, id.request, who->grant, id.scope};
}

static size_t slot_of(const acct_domain *d, ac_tx_id id)
{
    if (id.domain == d->cfg.key.id && id.number)
        for (size_t i = 0; i < AC_TX_SLOTS; ++i)
            if (d->tx.slots[i].result.id.number == id.number)
                return i;
    return AC_TX_SLOTS;
}

static int same_key(ac_domain a, ac_domain b)
{
    return a.id == b.id && a.root == b.root && a.ns == b.ns;
}

static acct_rc locate(acct_domain *d, const acct_execution *who, acct_id id, size_t *slot,
                      ac_tx_result *out)
{
    *slot = same_key(id.key, d->cfg.key) ? slot_of(d, id.number) : AC_TX_SLOTS;
    if (*slot == AC_TX_SLOTS || !same_actor(&d->ops[*slot].issuer, who))
        return ACCT_UNKNOWN;
    return from_tx(ac_tx_lookup(&d->store, binding(d, who, id), id.number, out));
}

static acct_rc issue_locked(acct_domain *d, const acct_execution *who, uint64_t request,
                            acct_scope scope, uint64_t until, acct_id *out)
{
    if (d->selection && (request != d->selection->request || until != d->selection->until))
        return ACCT_DENIED;
    if (acct_held(d) && !(scope == ACCT_HOME_RELEASE && d->releasing))
        return ACCT_BUSY;
    if (until > who->expires || until <= who->now)
        return ACCT_DENIED;
    if (request <= d->tx.last_request)
        return ACCT_CONFLICT;
    acct_id id = {.key = d->cfg.key, .request = request, .scope = scope};
    ac_tx_result result;
    d->issuing = who;
    ac_tx_id pin = d->releasing ? d->releasing->original.number : (ac_tx_id){0};
    acct_rc rc = from_tx(ac_tx_reserve_pinned(&d->store, binding(d, who, id), until, pin, &result));
    d->issuing = NULL;
    if (!rc) {
        if (slot_of(d, result.id) == AC_TX_SLOTS)
            return ACCT_RECOVERY;
        id.number = result.id;
        *out = id;
    }
    return rc;
}

acct_rc acct_issue_op(acct_domain *d, uint64_t request, acct_scope scope, uint64_t until,
                      acct_id *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (acct_id){0};
    if (!request || scope < ACCT_ACCOUNTS || scope > ACCT_MIXED)
        return ACCT_INVALID;
    acct_execution who;
    acct_rc rc = enter(d, ACCT_ADMIN, &who);
    if (rc)
        return rc;
    return leave(d, issue_locked(d, &who, request, scope, until, out));
}

typedef struct {
    const acct_view *view;
    int prepared, confirmed;
} group_check;

/* Check the original reservation, phase and epoch in the same critical
 * section as cancellation. A previous OLD outcome proves no diagnosis. */
static int group_current(acct_domain *d, const acct_execution *who, size_t slot, group_check *check)
{
    const acct_view *v = check->view;
    uint64_t epoch;
    ac_tx_result before;
    return d->ops[slot].prepared == check->prepared && same_actor(&v->who, who) &&
           !ac_tx_lookup(&d->store, binding(d, who, v->id), v->id.number, &before) &&
           before.outcome == AC_TX_RESERVED && !ac_tx_visible(&d->store, &epoch) &&
           epoch == v->epoch;
}

static acct_rc receipt(acct_domain *d, acct_id id, int cancel, ac_tx_result *out, int *unchanged,
                       group_check *check)
{
    if (unchanged)
        *unchanged = 0;
    if (!out)
        return ACCT_INVALID;
    *out = (ac_tx_result){0};
    acct_execution who;
    acct_rc rc = enter_for(d, ACCT_ADMIN, &who, id.request);
    if (rc)
        return rc;
    size_t k = slot_of(d, id.number);
    if (!same_key(id.key, d->cfg.key) || k == AC_TX_SLOTS || !same_actor(&d->ops[k].issuer, &who))
        rc = ACCT_UNKNOWN;
    else if (cancel) {
        int current = check && group_current(d, &who, k, check);
        rc = from_tx(ac_tx_cancel(&d->store, binding(d, &who, id), id.number, out));
        if (current && !rc && out->outcome == AC_TX_OLD && out->epoch == check->view->epoch)
            check->confirmed = 1;
    } else
        rc = from_tx(ac_tx_lookup(&d->store, binding(d, &who, id), id.number, out));
    int same = !rc && out->outcome == AC_TX_OLD && d->ops[k].unchanged;
    rc = leave(d, rc);
    if (!rc && unchanged)
        *unchanged = same;
    return rc;
}

acct_rc acct_lookup_edit(acct_domain *d, acct_id id, ac_tx_result *out, int *unchanged)
{
    if (!unchanged) {
        if (out)
            *out = (ac_tx_result){0};
        return ACCT_INVALID;
    }
    return receipt(d, id, 0, out, unchanged, NULL);
}

acct_rc acct_cancel_op(acct_domain *d, acct_id id, ac_tx_result *out)
{
    return receipt(d, id, 1, out, NULL, NULL);
}

acct_rc acct_cancel_group_edit(const acct_view *v, int prepared, ac_tx_result *out, int *confirmed)
{
    if (out)
        *out = (ac_tx_result){0};
    if (!confirmed)
        return ACCT_INVALID;
    *confirmed = 0;
    if (!v || !v->image || v->id.scope != ACCT_GROUPS || (prepared != 0 && prepared != 1))
        return ACCT_INVALID;
    group_check check = {v, prepared, 0};
    acct_rc rc = receipt(v->domain, v->id, 1, out, NULL, &check);
    if (!rc)
        *confirmed = check.confirmed;
    return rc;
}

acct_rc acct_lookup(acct_domain *d, acct_id id, ac_tx_result *out)
{
    return receipt(d, id, 0, out, NULL, NULL);
}

acct_rc acct_audit_lookup(acct_domain *d, acct_id id, acct_audit_record *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (acct_audit_record){0};
    acct_execution who;
    acct_rc rc = enter(d, ACCT_ADMIN, &who);
    if (rc)
        return rc;
    size_t k;
    ac_tx_result receipt;
    rc = locate(d, &who, id, &k, &receipt);
    if (!rc && receipt.outcome != AC_TX_NEW)
        rc = ACCT_NOT_FOUND;
    if (!rc) {
        const acct_audit_record *entry = &d->ops[k].audit;
        if (entry->operation != receipt.id.number || entry->epoch != receipt.epoch || !entry->kind)
            rc = ACCT_RECOVERY;
        else
            *out = *entry;
    }
    return leave(d, rc);
}

static acct_rc reserved(acct_domain *d, const acct_execution *who, acct_id id, size_t *k)
{
    if (acct_held(d) && !(id.scope == ACCT_HOME_RELEASE && d->releasing))
        return ACCT_BUSY;
    ac_tx_result result;
    acct_rc rc = locate(d, who, id, k, &result);
    if (!rc && result.outcome != AC_TX_RESERVED)
        rc = ACCT_CONFLICT;
    if (!rc && d->ops[*k].selected &&
        (!d->selection || d->selection->delivering || id.request != d->selection->request))
        rc = ACCT_DENIED;
    return rc;
}

int acct_archive_creation_required(const acct_domain *d)
{
    return d && d->archive;
}

int acct_failure_route(const acct_domain *d, ac_failure_handler handler)
{
    return d && (!d->archive || d->failure == handler);
}

/* This is a read of the caller-owned write snapshot, never a second lock.
 * The final account commit separately checks the original transaction epoch. */
acct_rc acct_failure_state(const acct_view *v, size_t index, const ac_fail_state **out)
{
    *out = NULL;
    if (!v->image || index >= v->image->ids.count)
        return ACCT_INVALID;
    if (v->domain->archive) {
        if (!v->failures || !v->failures[index].revision)
            return ACCT_RECOVERY;
        *out = &v->failures[index];
    }
    return ACCT_OK;
}

static acct_rc capture(acct_domain *d, acct_view *v)
{
    ac_scratch scratch;
    ac_id_result check = ac_image_check(d->current, &d->checkpoint, &scratch);
    if (check != AC_ID_OK) {
        (void)ward_memzero(&scratch, sizeof(scratch));
        return from_image(check);
    }
    ac_span files[AC_TABLES];
    for (int i = 0; i < AC_TABLES; ++i)
        files[i] = ac_image_table(d->current, (ac_kind)i);
    if (ac_index_files(files, d->cfg.gshadow, d->cfg.split, &scratch).error) {
        (void)ward_memzero(&scratch, sizeof(scratch));
        return ACCT_FORMAT;
    }
    v->users = scratch.used[AC_PASSWD];
    v->groups = scratch.used[AC_GROUP];
    for (size_t i = 0; i < v->users; ++i) {
        ac_ref ref = scratch.rows[AC_PASSWD][i];
        summary_row *r = &v->rows[i];
        r->uid = (uint32_t)ref.id;
        r->primary = (uint32_t)ref.primary;
        r->length = ref.name.size;
        memcpy(r->name, ref.name.data, r->length);
    }
    (void)ward_memzero(&scratch, sizeof(scratch));
    if (v->image) {
        *v->image = *d->current;
        v->checkpoint = d->checkpoint;
        if (d->archive && v->id.scope == ACCT_ACCOUNTS) {
            v->failures = calloc(AC_ROWS, sizeof(*v->failures));
            if (!v->failures)
                return ACCT_LIMIT;
            return d->capture_failures(d, v->failures);
        }
    }
    return ACCT_OK;
}

acct_rc acct_snapshot(acct_domain *d, const acct_id *id, acct_view **out)
{
    if (!out)
        return ACCT_INVALID;
    *out = NULL;
    if (!d)
        return ACCT_INVALID;
    acct_view *v = calloc(1, sizeof(*v));
    if (!v)
        return ACCT_LIMIT;
    if (id && (id->scope < ACCT_ACCOUNTS || id->scope > ACCT_MIXED)) {
        acct_view_drop(&v);
        return ACCT_DENIED;
    }
    if (id && !(v->image = calloc(1, sizeof(ac_image)))) {
        acct_view_drop(&v);
        return ACCT_LIMIT;
    }
    acct_rc rc = enter(d, id ? ACCT_ADMIN : ACCT_INSPECT, &v->who);
    if (!rc) {
        size_t k;
        if (id) {
            rc = reserved(d, &v->who, *id, &k);
            if (!rc && d->ops[k].prepared)
                rc = ACCT_CONFLICT;
        }
        if (!rc)
            rc = from_tx(ac_tx_visible(&d->store, &v->epoch));
        if (!rc) {
            v->domain = d;
            if (id)
                v->id = *id;
            rc = capture(d, v);
        }
        rc = leave(d, rc);
    }
    if (rc) {
        acct_view_drop(&v);
        return rc;
    }
    *out = v;
    return ACCT_OK;
}

void acct_view_drop(acct_view **view)
{
    if (view && *view) {
        discard((*view)->failures, AC_ROWS * sizeof(ac_fail_state));
        discard((*view)->image, sizeof(ac_image));
        discard(*view, sizeof(**view));
        *view = NULL;
    }
}

static acct_rc check_reader(const acct_view *v)
{
    if (!v)
        return ACCT_INVALID;
    acct_execution who;
    acct_rc rc = enter(v->domain, ACCT_INSPECT, &who);
    if (rc)
        return rc;
    return leave(v->domain, same_actor(&v->who, &who) ? ACCT_OK : ACCT_DENIED);
}

acct_rc acct_verify(const acct_view *v)
{
    acct_rc rc = check_reader(v);
    if (rc)
        return rc;
    if (!v->image)
        return ACCT_DENIED;
    ac_scratch scratch;
    rc = from_image(ac_image_check(v->image, &v->checkpoint, &scratch));
    (void)ward_memzero(&scratch, sizeof(scratch));
    return rc;
}

acct_rc acct_write_index(const acct_view *v, uint64_t grant, ac_scratch *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_scratch){0};
    if (!v || !v->image || !grant || v->who.grant != grant)
        return ACCT_DENIED;
    acct_domain *d = v->domain;
    acct_execution who;
    acct_rc rc = enter(d, ACCT_ADMIN, &who);
    if (rc)
        return rc;
    size_t k;
    rc = reserved(d, &who, v->id, &k);
    if (!rc && (!same_actor(&v->who, &who) || d->ops[k].prepared || v->epoch != d->tx.epoch))
        rc = ACCT_CONFLICT;
    rc = leave(d, rc);
    if (rc)
        return rc;
    ac_span files[AC_TABLES];
    for (int i = 0; i < AC_TABLES; ++i)
        files[i] = ac_image_table(v->image, (ac_kind)i);
    return ac_index_files(files, v->image->gshadow, v->image->split, out).error ? ACCT_FORMAT
                                                                                : ACCT_OK;
}

/* The index refers to the captured image. Check uniqueness on that immutable
 * copy, then revalidate its epoch, the grant and the reservation under one
 * lock. An ordinary cancellation can never produce the unchanged reason. */
acct_rc acct_group_unchanged(const acct_view *v, uint64_t grant, ac_span name, uint32_t gid,
                             ac_tx_result *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_tx_result){0};
    if (!v || v->id.scope != ACCT_GROUPS || !gid || gid == UINT32_MAX || !name.data || !name.size ||
        name.size > AC_ID_NAME_MAX || (name.size == 4 && !memcmp(name.data, "root", 4)))
        return ACCT_DENIED;
    ac_scratch index;
    acct_rc rc = acct_write_index(v, grant, &index);
    if (rc)
        return rc;
    size_t matches = 0;
    for (size_t i = 0; i < index.used[AC_GROUP]; ++i) {
        const ac_ref *row = &index.rows[AC_GROUP][i];
        if (row->name.size == name.size && !memcmp(row->name.data, name.data, name.size)) {
            ++matches;
            if (row->id != gid)
                rc = ACCT_CONFLICT;
        }
    }
    (void)ward_memzero(&index, sizeof(index));
    if (rc || matches != 1)
        return ACCT_CONFLICT;
    acct_domain *d = v->domain;
    acct_execution who;
    rc = enter(d, ACCT_ADMIN, &who);
    if (rc)
        return rc;
    size_t slot;
    uint64_t epoch = 0;
    rc = reserved(d, &who, v->id, &slot);
    if (!rc)
        rc = from_tx(ac_tx_visible(&d->store, &epoch));
    if (!rc && (epoch != v->epoch || d->ops[slot].prepared || !same_actor(&v->who, &who)))
        rc = ACCT_CONFLICT;
    ac_tx_result result = {0};
    if (!rc) {
        d->unchanged_slot = slot + 1;
        rc = from_tx(ac_tx_cancel(&d->store, binding(d, &who, v->id), v->id.number, &result));
        d->unchanged_slot = 0;
        if (!rc && (result.outcome != AC_TX_OLD || result.epoch != epoch))
            rc = ACCT_RECOVERY;
    }
    rc = leave(d, rc);
    if (!rc)
        *out = result;
    return rc;
}

acct_rc acct_status(const acct_view *v, acct_summary *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (acct_summary){0};
    acct_rc rc = check_reader(v);
    if (!rc)
        *out = (acct_summary){v->epoch, v->users, v->groups};
    return rc;
}

acct_rc acct_find(const acct_view *v, ac_span name, uint32_t *uid, uint32_t *primary)
{
    if (uid)
        *uid = 0;
    if (primary)
        *primary = 0;
    if (!uid || !primary || uid == primary || name.size > AC_ID_NAME_MAX || !ac_name_valid(name))
        return ACCT_INVALID;
    acct_rc rc = check_reader(v);
    if (rc)
        return rc;
    for (size_t i = 0; i < v->users; ++i) {
        const summary_row *r = &v->rows[i];
        if (r->length == name.size && !memcmp(r->name, name.data, r->length)) {
            *uid = r->uid;
            *primary = r->primary;
            return ACCT_OK;
        }
    }
    return ACCT_NOT_FOUND;
}

acct_rc acct_admin_check(const acct_view *v)
{
    acct_rc rc = check_reader(v);
    if (rc)
        return rc;
    return v->who.role == ACCT_ADMIN ? ACCT_OK : ACCT_DENIED;
}

/* Only columns 3..8 are signed days. The ninth column is a separate
 * unsigned flag and must never be cast into the day array. */
static acct_rc age_days(const ac_record *row, int64_t days[6])
{
    for (size_t k = 0; k < 6; ++k) {
        if (row->number[k + 2] > INT64_MAX) {
            memset(days, 0, 6 * sizeof(*days));
            return ACCT_LIMIT;
        }
        days[k] = row->fields[k + 2].size ? (int64_t)row->number[k + 2] : -1;
    }
    return ACCT_OK;
}

acct_rc acct_age_summary(const acct_view *v, ac_span name, int64_t days[6])
{
    if (!days)
        return ACCT_INVALID;
    memset(days, 0, 6 * sizeof(*days));
    uint32_t uid, primary;
    acct_rc rc = acct_find(v, name, &uid, &primary);
    if (rc)
        return rc;
    if (v->who.role != ACCT_ADMIN && (uid != v->who.real_uid || uid != v->who.effective_uid))
        return ACCT_DENIED;
    acct_domain *d = v->domain;
    acct_execution who;
    rc = enter(d, ACCT_INSPECT, &who);
    if (rc)
        return rc;
    uint64_t epoch = 0;
    rc = from_tx(ac_tx_visible(&d->store, &epoch));
    if (!rc && (!same_actor(&v->who, &who) || epoch != v->epoch))
        rc = ACCT_CONFLICT;
    if (!rc) {
        ac_record row;
        if (ac_image_find(d->current, AC_SHADOW, name, &row, NULL) != AC_ID_OK)
            rc = ACCT_FORMAT;
        else
            rc = age_days(&row, days);
        (void)ward_memzero(&row, sizeof(row));
    }
    return leave(d, rc);
}

static int scope_accepts(acct_scope scope, ac_change_kind k)
{
    return scope == ACCT_MIXED || (scope == ACCT_ACCOUNTS && k < AC_GROUP_CREATE) ||
           (scope == ACCT_GROUPS && k >= AC_GROUP_CREATE);
}

void acct_plan_drop(acct_plan **plan)
{
    if (!plan || !*plan)
        return;
    discard((*plan)->candidate, sizeof(ac_image));
    discard(*plan, sizeof(**plan));
    *plan = NULL;
}

/* Reserve exactly one preparation attempt, then build without the domain lock.
 * Failure or abandonment can only be cancelled or age out, never rebound. */
static acct_rc begin(acct_domain *d, const acct_view *v, size_t count, acct_plan **out)
{
    if (!out)
        return ACCT_INVALID;
    *out = NULL;
    if (!d || !v || v->domain != d || !count)
        return ACCT_INVALID;
    if (count > ACCT_BATCH_MAX)
        return ACCT_LIMIT;
    if (!v->id.request)
        return ACCT_DENIED;
    acct_execution who;
    acct_rc rc = enter(d, ACCT_ADMIN, &who);
    if (rc)
        return rc;
    size_t k;
    rc = reserved(d, &who, v->id, &k);
    if (!rc && (!same_actor(&v->who, &who) || d->ops[k].prepared || v->epoch != d->tx.epoch))
        rc = ACCT_CONFLICT;
    if (!rc) {
        d->ops[k].prepared = 1;
        /* Losing an abandoned plan must not permit a fresh preparation
         * against the same reservation after a restart. */
        if (d->save) {
            d->tx.checkpoint = d->store.now;
            rc = from_tx(d->save(d, AC_TX_RESYNC, &d->tx));
        }
    }
    rc = leave(d, rc);
    if (rc)
        return rc;
    acct_plan *p = calloc(1, sizeof(*p));
    if (!p)
        return ACCT_LIMIT;
    p->domain = d;
    p->who = who;
    p->id = v->id;
    p->epoch = v->epoch;
    p->count = count;
    p->candidate = calloc(1, sizeof(*p->candidate));
    if (!p->candidate) {
        acct_plan_drop(&p);
        return ACCT_LIMIT;
    }
    *out = p;
    return ACCT_OK;
}

acct_rc acct_prepare_sort(acct_domain *d, const acct_view *v, acct_plan **out)
{
    if (!out)
        return ACCT_INVALID;
    *out = NULL;
    if (!v || (v->id.scope != ACCT_ACCOUNTS && v->id.scope != ACCT_GROUPS))
        return ACCT_DENIED;
    acct_plan *p;
    acct_rc rc = begin(d, v, 1, &p);
    if (rc)
        return rc;
    ac_scratch scratch;
    ac_kind table = v->id.scope == ACCT_ACCOUNTS ? AC_PASSWD : AC_GROUP;
    rc = from_image(ac_sort_image(v->image, table, p->candidate, &scratch));
    if (!rc)
        rc = from_image(ac_image_check(p->candidate, &v->checkpoint, &scratch));
    (void)ward_memzero(&scratch, sizeof(scratch));
    if (rc)
        acct_plan_drop(&p);
    *out = p;
    return rc;
}

/* Check final values only. Changes in a batch may temporarily invert
 * min/max. A renamed owner stays in scope, a removed owner no longer does. */
acct_rc acct_check_age(const ac_image *image, ac_span name)
{
    ac_record row;
    if (ac_image_find(image, AC_SHADOW, name, &row, NULL) != AC_ID_OK)
        return ACCT_FORMAT;
    int64_t days[6];
    acct_rc rc = age_days(&row, days);
    (void)ward_memzero(&row, sizeof(row));
    return rc ? rc : ac_age_validate(days);
}

acct_rc acct_prepare(acct_domain *d, const acct_view *v, const ac_change *batch, size_t count,
                     acct_plan **out)
{
    return acct_prepare_detail(d, v, batch, count, out, NULL);
}

acct_rc acct_prepare_detail(acct_domain *d, const acct_view *v, const ac_change *batch,
                            size_t count, acct_plan **out, ac_group_error *error)
{
    if (error)
        *error = AC_GERR_NONE;
    if (!out)
        return ACCT_INVALID;
    *out = NULL;
    if (!batch)
        return ACCT_INVALID;
    acct_plan *p;
    acct_rc rc = begin(d, v, count, &p);
    if (rc)
        return rc;
    ac_image *tmp = calloc(1, sizeof(*tmp));
    if (!tmp)
        rc = ACCT_LIMIT;
    ac_scratch scratch;
    uint64_t changed_age[ACCT_BATCH_MAX] = {0};
    size_t changed_count = 0;
    for (size_t i = 0; !rc && i < count; ++i) {
        if (batch[i].kind < AC_USER_CREATE || batch[i].kind >= AC_EDIT_BOUND) {
            rc = ACCT_INVALID;
            break;
        }
        if (!scope_accepts(v->id.scope, batch[i].kind)) {
            rc = ACCT_DENIED;
            break;
        }
        const ac_image *source = i ? p->candidate : v->image;
        rc = from_image(ac_image_rewrite_detail(source, &batch[i], tmp, &scratch,
                                                v->id.scope == ACCT_GROUPS ? error : NULL));
        if (!rc && batch[i].kind == AC_USER_AGE) {
            ac_id_snapshot target;
            rc = from_image(ac_id_read(&tmp->ids, batch[i].name, &target));
            if (!rc)
                changed_age[changed_count++] = target.target.owner.account;
            (void)ward_memzero(&target, sizeof(target));
        }
        ac_image *swap = tmp;
        tmp = p->candidate;
        p->candidate = swap;
    }
    (void)ward_memzero(&scratch, sizeof(scratch));
    discard(tmp, sizeof(*tmp));
    for (size_t i = 0; !rc && changed_count && i < p->candidate->ids.count; ++i) {
        const ac_subject *s = &p->candidate->ids.rows[i];
        for (size_t j = 0; j < changed_count; ++j)
            if (s->owner.account == changed_age[j]) {
                rc = acct_check_age(p->candidate, (ac_span){s->name, s->size});
                break;
            }
    }
    if (rc)
        acct_plan_drop(&p);
    *out = p;
    return rc;
}

static unsigned changed(const ac_image *a, const ac_image *b)
{
    unsigned mask = 0;
    for (int i = 0; i < AC_TABLES; ++i) {
        const ac_table *x = &a->tables[i], *y = &b->tables[i];
        if (x->length != y->length || memcmp(x->bytes, y->bytes, x->length))
            mask |= 1u << (unsigned)i;
    }
    for (size_t i = 0; i < AC_ROWS; ++i) {
        const ac_history_row *x = &a->history[i], *y = &b->history[i];
        if (x->length != y->length || x->owner.account != y->owner.account ||
            x->owner.serial != y->owner.serial || memcmp(x->data, y->data, x->length)) {
            mask |= 1u << AC_TABLES;
            break;
        }
    }
    return mask;
}

static acct_rc commit(acct_domain *d, acct_plan *p, const acct_execution *who, ac_tx_result *out)
{
    size_t k;
    acct_rc rc = reserved(d, who, p->id, &k);
    if (rc)
        return rc;
    if (!same_actor(&p->who, who) || !d->ops[k].prepared || p->epoch != d->tx.epoch)
        return ACCT_CONFLICT;
    if (d->staged || !d->tx.page)
        return ACCT_RECOVERY;
    if (d->tx.epoch == UINT64_MAX)
        return ACCT_LIMIT;
    uint64_t ticket = 0;
    if (p->hook) {
        if (!d->archive || !p->hook->prepare || !p->hook->verify)
            return ACCT_DENIED;
        rc = p->hook->prepare(p->hook->context, d, who, p->id, p->candidate, &ticket);
        if (rc)
            return rc;
        acct_execution fresh = *who;
        rc = acct_refresh(d, &fresh, (acct_deadline){d->store.now, d->tx.slots[k].until});
        if (rc)
            return rc;
    }
    ac_tx_plan tx = {.id = p->id.number,
                     .owner = binding(d, who, p->id),
                     .epoch = p->epoch,
                     .manifest = p->id.number.number,
                     .recipients = d->cfg.recipients};
    unsigned mask = changed(d->current, p->candidate);
    int failure = p->id.scope == ACCT_FAILURES;
    if (failure)
        mask |= ACCT_FAILURE_BIT;
    else if (d->project)
        mask |= d->project(d, p->candidate);
    for (int i = AC_TX_PASSWD; i < AC_TX_END; ++i) {
        int target = i;
        if (i >= AC_TX_PASSWD_BACKUP && i <= AC_TX_GSHADOW_BACKUP)
            target = i - AC_TX_PASSWD_BACKUP + AC_TX_PASSWD;
        if (target >= AC_TX_PASSWD && target <= AC_TX_GSHADOW) {
            if (!(mask & (1u << (unsigned)(target - AC_TX_PASSWD))))
                continue;
        } else if (target == AC_TX_HISTORY) {
            if (!(mask & (1u << AC_TABLES)))
                continue;
        } else if (target == AC_TX_FAILURE) {
            if (!(mask & ACCT_FAILURE_BIT))
                continue;
        } else if (target != AC_TX_META && target != AC_TX_AUDIT &&
                   !(target == AC_TX_OUTBOX && tx.recipients))
            continue;
        ac_tx_image prior = d->tx.images[i];
        tx.items[tx.count++] =
            (ac_tx_item){(ac_tx_target)i, prior.mount, prior.version, tx.epoch + 1};
    }
    if (ticket) {
        d->ops[k].ticket = ticket;
        if (p->hook->source)
            d->ops[k].source = *p->hook->source;
        mask |= ACCT_HOME_BIT;
        if (p->id.scope != ACCT_HOME_RELEASE)
            mask |= (unsigned)p->hook->transfer << ACCT_HOME_SHIFT;
    }
    d->ops[k].event = (acct_event){.key = d->cfg.key,
                                   .epoch = tx.epoch + 1,
                                   .operation = tx.id.number,
                                   .changed_tables = mask,
                                   .changes = p->count};
    d->ops[k].audit =
        (acct_audit_record){.operation = tx.id.number,
                            .epoch = tx.epoch + 1,
                            .changes = p->count,
                            .old_skipped = p->old_skipped,
                            .unverified = acct_import_scope(p->id.scope) ? p->count : 0,
                            .exceptions = p->exceptions,
                            .kind = acct_marker_scope(p->id.scope) ? acct_marker_audit(p->id.scope)
                                    : p->id.scope == ACCT_HOME_RELEASE ? ACCT_AUDIT_HOME_RELEASE
                                    : failure                          ? ACCT_AUDIT_FAILURE
                                    : p->old_skipped                   ? ACCT_AUDIT_ADMIN_NO_OLD
                                                                       : ACCT_AUDIT_EDIT};
    d->staged = p->candidate;
    p->candidate = NULL;
    d->creation = p->hook;
    rc = from_tx(ac_tx_apply(&d->store, tx.owner, tx.id, &tx, out));
    d->creation = NULL;
    if (d->staged && d->tx.log.area == AC_TX_IDLE) {
        discard(d->staged, sizeof(*d->staged));
        d->staged = NULL;
    }
    return rc;
}

acct_rc acct_apply(acct_domain *d, acct_plan **plan, ac_tx_result *out)
{
    return acct_apply_checked(d, plan, out, NULL);
}

acct_rc acct_apply_checked(acct_domain *d, acct_plan **plan, ac_tx_result *out,
                           const ac_creation_hook *hook)
{
    if (out)
        *out = (ac_tx_result){0};
    if (!plan || !*plan)
        return ACCT_INVALID;
    acct_plan *p = *plan;
    p->hook = hook;
    *plan = NULL;
    acct_rc rc = ACCT_INVALID;
    if (out && d && d == p->domain) {
        acct_execution who;
        rc = enter(d, ACCT_ADMIN, &who);
        if (!rc)
            rc = leave(d, commit(d, p, &who, out));
    }
    acct_plan_drop(&p);
    return rc;
}

acct_rc acct_recover(acct_domain *d)
{
    acct_execution who;
    acct_rc rc = enter(d, ACCT_ADMIN, &who);
    if (rc)
        return rc;
    rc = from_tx(ac_tx_recover(&d->store));
    /* Private operations and selected fixtures have no resumable caller-side plan.
     * A crash after its reservation but before BEGIN leaves no decision.
     * Resolve just those slots. Ordinary edit plans may still be in use. */
    for (size_t i = 0; !rc && i < AC_TX_SLOTS; ++i) {
        const ac_tx_slot *slot = &d->tx.slots[i];
        if ((d->ops[i].selected || slot->owner.scope == ACCT_FAILURES ||
             slot->owner.scope == ACCT_HOME_RELEASE || acct_marker_scope(slot->owner.scope)) &&
            slot->result.outcome == AC_TX_RESERVED) {
            ac_tx_result result;
            rc = from_tx(ac_tx_cancel(&d->store, slot->owner, slot->result.id, &result));
        }
    }
    if (!rc && d->staged && d->tx.log.area == AC_TX_IDLE) {
        discard(d->staged, sizeof(*d->staged));
        d->staged = NULL;
    }
    return leave(d, rc);
}

acct_rc acct_notify_next(acct_domain *d, acct_event *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (acct_event){0};
    acct_execution who;
    acct_rc rc = enter(d, ACCT_DELIVER, &who);
    if (rc)
        return rc;
    ac_tx_id id;
    rc = from_tx(ac_tx_next(&d->store, who.recipient, &id));
    if (!rc) {
        size_t k = slot_of(d, id);
        if (k == AC_TX_SLOTS)
            rc = ACCT_RECOVERY;
        else {
            *out = d->ops[k].event;
            out->recipient = who.recipient;
        }
    }
    return leave(d, rc);
}

acct_rc acct_notify_ack(acct_domain *d, const acct_event *event)
{
    if (!event)
        return ACCT_INVALID;
    acct_execution who;
    acct_rc rc = enter(d, ACCT_DELIVER, &who);
    if (rc)
        return rc;
    ac_tx_id id = {d->cfg.key.id, event->operation};
    size_t k = slot_of(d, id);
    if (k == AC_TX_SLOTS || !same_key(d->cfg.key, event->key) ||
        who.recipient != event->recipient || event->epoch != d->ops[k].event.epoch ||
        event->changed_tables != d->ops[k].event.changed_tables ||
        event->changes != d->ops[k].event.changes)
        return leave(d, ACCT_UNKNOWN);
    return leave(d, from_tx(ac_tx_ack(&d->store, who.recipient, id)));
}

/* The callback supplies only replacement data. Validate its write set
 * independently of the issuer, in addition to the identity projection. */
static int same_bytes(ac_span a, ac_span b)
{
    return a.size == b.size && (!a.size || !memcmp(a.data, b.data, a.size));
}

static acct_rc affected_rows(const ac_image *image, const ac_span *names, size_t count,
                             uint64_t *bits)
{
    *bits = 0;
    for (size_t i = 0; i < count; ++i) {
        if (names[i].size > AC_ID_NAME_MAX || !ac_name_valid(names[i]))
            return ACCT_INVALID;
        size_t k = 0;
        while (k < image->ids.count) {
            const ac_subject *s = &image->ids.rows[k];
            if (same_bytes(names[i], (ac_span){s->name, s->size}))
                break;
            ++k;
        }
        if (k == image->ids.count)
            return ACCT_NOT_FOUND;
        uint64_t bit = UINT64_C(1) << k;
        if (*bits & bit)
            return ACCT_CONFLICT;
        *bits |= bit;
    }
    return ACCT_OK;
}

static acct_rc check_projection(const ac_image *src, const ac_image *dst, uint64_t bits)
{
    if (src->gshadow != dst->gshadow || src->split != dst->split)
        return ACCT_CONFLICT;
    for (int k = 0; k < AC_TABLES; ++k)
        if (k != AC_SHADOW &&
            !same_bytes(ac_image_table(src, (ac_kind)k), ac_image_table(dst, (ac_kind)k)))
            return ACCT_CONFLICT;
    for (size_t i = 0; i < src->ids.count; ++i) {
        const ac_subject *s = &src->ids.rows[i];
        ac_span name = {s->name, s->size};
        int selected = (bits & (UINT64_C(1) << i)) != 0;
        if (!selected) {
            const ac_history_row *a = &src->history[i], *b = &dst->history[i];
            if (!same_bytes((ac_span){a->data, a->length}, (ac_span){b->data, b->length}))
                return ACCT_CONFLICT;
        }
        ac_record before, after;
        acct_rc rc = ACCT_OK;
        if (ac_image_find(src, AC_SHADOW, name, &before, NULL) ||
            ac_image_find(dst, AC_SHADOW, name, &after, NULL))
            rc = ACCT_FORMAT;
        for (size_t field = 1; !rc && field < AC_FIELDS; ++field) {
            if (selected && (field == 1 || field == 2))
                continue;
            if (!same_bytes(before.fields[field], after.fields[field]))
                rc = ACCT_CONFLICT;
        }
        (void)ward_memzero(&before, sizeof(before));
        (void)ward_memzero(&after, sizeof(after));
        if (rc)
            return rc;
    }
    return ACCT_OK;
}

acct_rc acct_refresh(acct_domain *d, acct_execution *who, acct_deadline limits)
{
    acct_execution current = {0};
    acct_rc rc = d->cfg.current(d->cfg.context, &current);
    if (rc)
        return rc;
    if (!same_actor(who, &current) || current.now >= current.expires ||
        current.now < limits.observed || (limits.until && current.now >= limits.until))
        return ACCT_DENIED;
    rc = selected(d, &current);
    if (rc)
        return rc;
    *who = current;
    d->store.now = current.now;
    return ACCT_OK;
}

acct_rc acct_protected_update(acct_domain *d, const acct_view *v, const ac_span *names,
                              size_t count, void *ctx, acct_transform prepare,
                              acct_transform finish, ac_tx_result *out)
{
    return acct_checked_update(d, v, names, count, ctx, prepare, finish, NULL, out);
}

acct_rc acct_checked_update(acct_domain *d, const acct_view *v, const ac_span *names, size_t count,
                            void *ctx, acct_transform prepare, acct_transform finish,
                            const acct_deadline *limits, ac_tx_result *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_tx_result){0};
    if (!v || !names || !ctx || !prepare || !finish || v->id.scope != ACCT_ACCOUNTS)
        return ACCT_INVALID;
    acct_plan *p;
    acct_rc rc = begin(d, v, count, &p);
    if (rc)
        return rc;
    *p->candidate = *v->image;
    rc = prepare(ctx, v->image, &p->who, &p->id, p->candidate);
    uint64_t bits = 0;
    if (!rc)
        rc = affected_rows(v->image, names, count, &bits);
    acct_execution who;
    if (!rc)
        rc = enter(d, ACCT_ADMIN, &who);
    if (!rc) {
        size_t k;
        rc = reserved(d, &who, p->id, &k);
        if (!rc && (!same_actor(&p->who, &who) || p->epoch != d->tx.epoch || !d->ops[k].prepared))
            rc = ACCT_CONFLICT;
        if (!rc)
            rc = finish(ctx, d->current, &who, &p->id, p->candidate);
        if (!rc) {
            ac_scratch scratch;
            ac_id_map expected = d->checkpoint;
            for (size_t i = 0; !rc && i < count; ++i) {
                ac_id_snapshot target;
                rc = from_image(ac_id_read(&expected, names[i], &target));
                if (!rc)
                    rc = acct_check_age(p->candidate, names[i]);
                if (!rc)
                    rc = from_image(
                        ac_id_apply(&expected, &target, (ac_id_edit){.op = AC_CREDENTIAL}));
                (void)ward_memzero(&target, sizeof(target));
            }
            if (!rc)
                rc = from_image(ac_image_check(p->candidate, &expected, &scratch));
            if (!rc)
                rc = check_projection(d->current, p->candidate, bits);
            (void)ward_memzero(&expected, sizeof(expected));
            (void)ward_memzero(&scratch, sizeof(scratch));
        }
        if (!rc && d->archive) {
            rc = acct_refresh(d, &who, limits ? *limits : (acct_deadline){0});
            if (!rc && who.now >= d->tx.slots[k].until)
                rc = ACCT_DENIED;
        }
        if (!rc) {
            /* This bridge is reserved for administrative replacements with
             * no prior plaintext. finish checked that fact for every item. */
            p->old_skipped = p->count;
            rc = commit(d, p, &who, out);
        }
        rc = leave(d, rc);
    }
    acct_plan_drop(&p);
    return rc;
}

acct_rc acct_reserve_marker(acct_domain *d, const acct_execution *who, uint64_t request,
                            acct_scope scope, uint64_t until, acct_id *out)
{
    if (!d->archive || !acct_marker_scope(scope) || !request)
        return ACCT_INVALID;
    return issue_locked(d, who, request, scope, until, out);
}

acct_rc acct_commit_marker(acct_domain *d, const acct_execution *who, acct_id id, uint64_t epoch,
                           ac_image **candidate, size_t changes, size_t exceptions,
                           ac_tx_result *out)
{
    if (!d->archive || !acct_marker_scope(id.scope) || !candidate || !*candidate)
        return ACCT_INVALID;
    size_t k;
    acct_rc rc = reserved(d, who, id, &k);
    if (rc)
        return rc;
    if (epoch != d->tx.epoch || d->ops[k].prepared ||
        !acct_marker_shape(id.scope, changed(d->current, *candidate), changes, exceptions))
        return ACCT_CONFLICT;
    acct_plan plan = {.domain = d,
                      .who = *who,
                      .id = id,
                      .epoch = epoch,
                      .count = changes,
                      .old_skipped = acct_import_scope(id.scope) ? changes : 0,
                      .exceptions = exceptions,
                      .candidate = *candidate};
    d->ops[k].prepared = 1;
    rc = commit(d, &plan, who, out);
    *candidate = plan.candidate;
    return rc;
}

/* Release owns a dedicated reservation. Only this operation may enter
 * while the archive is held, and it cannot recycle the original slot.
 * The candidate copies every account, history and ledger unchanged. */
acct_rc acct_commit_release(acct_domain *d, acct_execution *who, ac_release_record *release,
                            const ac_creation_hook *hook, uint64_t until, ac_tx_result *receipt)
{
    if (!acct_held(d) || acct_releases(d) >= AC_HOME_HISTORY || !d->archive || !hook)
        return ACCT_CONFLICT;
    if (d->tx.epoch == UINT64_MAX)
        return ACCT_LIMIT;
    acct_plan plan = {.domain = d, .who = *who, .epoch = d->tx.epoch, .count = 1, .hook = hook};
    plan.candidate = malloc(sizeof(*plan.candidate));
    if (!plan.candidate)
        return ACCT_LIMIT;
    *plan.candidate = *d->current;
    release->epoch = d->tx.epoch + 1;
    d->releasing = release;
    acct_rc rc = issue_locked(d, who, release->id.request, ACCT_HOME_RELEASE, until, &plan.id);
    if (!rc) {
        release->id = plan.id;
        d->ops[slot_of(d, plan.id.number)].prepared = 1;
        rc = commit(d, &plan, who, receipt);
        /* Before BEGIN, an authorization or evidence change can abort
         * without any recovery. Resolve the private reservation now. */
        if (rc && plan.candidate) {
            if (ac_tx_cancel(&d->store, binding(d, who, plan.id), plan.id.number, receipt) ||
                receipt->outcome != AC_TX_OLD)
                rc = ACCT_RECOVERY;
        } else if (rc || receipt->outcome != AC_TX_NEW) {
            rc = ACCT_UNKNOWN;
        }
    }
    d->releasing = NULL;
    discard(plan.candidate, sizeof(*plan.candidate));
    return rc;
}

static acct_rc commit_failure(acct_domain *d, const acct_execution *who, ac_failure_effect *effect)
{
    /* Reserve only after reauthorization, deduplication and candidate validation.
     * An interrupted private reservation cannot be reused for an account edit. */
    acct_plan plan = {.domain = d, .who = *who, .epoch = d->tx.epoch, .count = 1};
    plan.candidate = malloc(sizeof(*plan.candidate));
    if (!plan.candidate)
        return ACCT_LIMIT;
    *plan.candidate = *d->current;
    acct_rc rc = issue_locked(d, who, effect->request, ACCT_FAILURES,
                              effect->until ? effect->until : who->expires, &effect->id);
    if (!rc) {
        plan.id = effect->id;
        d->ops[slot_of(d, plan.id.number)].prepared = 1;
        ac_tx_result result;
        rc = commit(d, &plan, who, &result);
        if (rc || result.outcome != AC_TX_NEW)
            rc = ACCT_RECOVERY;
    }
    discard(plan.candidate, sizeof(*plan.candidate));
    return rc;
}

/* Lock order for this bridge is domain, then the one ledger selected by
 * stable identity. The visitor receives no domain, table or write-plan handle. */
acct_rc acct_domain_visit(acct_domain *d, const acct_view *v, ac_span name, void *ctx,
                          acct_subject_visit visit, ac_failure_effect *effect)
{
    if (!d || !v || !ctx || !visit || v->domain != d || v->image || name.size > AC_ID_NAME_MAX ||
        !ac_name_valid(name))
        return ACCT_INVALID;
    acct_execution who;
    acct_rc rc = enter(d, ACCT_ADMIN, &who);
    if (rc)
        return rc;
    if (acct_held(d))
        return leave(d, ACCT_BUSY);
    /* Archive domains must not resolve an unrelated in-memory ledger. */
    if (!same_actor(&v->who, &who) || !!effect != !!d->archive)
        return leave(d, ACCT_DENIED);
    uint64_t epoch = 0;
    rc = from_tx(ac_tx_visible(&d->store, &epoch));
    if (rc || epoch != v->epoch)
        return leave(d, rc ? rc : ACCT_CONFLICT);
    ac_scratch scratch;
    rc = from_image(ac_image_check(d->current, &d->checkpoint, &scratch));
    (void)ward_memzero(&scratch, sizeof(scratch));
    ac_id_snapshot subject;
    if (!rc)
        rc = from_image(ac_id_read(&d->current->ids, name, &subject));
    if (!rc)
        rc = visit(ctx, &subject, &who, epoch);
    if (!rc && effect) {
        rc = acct_refresh(d, &who, (acct_deadline){.until = effect->until});
        if (!rc && effect->write)
            rc = commit_failure(d, &who, effect);
    }
    return leave(d, rc);
}

acct_rc acct_bound_subject(acct_domain *d, const acct_view *v, ac_span name, void *ctx,
                           acct_subject_visit visit)
{
    return acct_domain_visit(d, v, name, ctx, visit, NULL);
}

static acct_rc migration(const acct_view *v, ac_domain key, ac_id_map *out)
{
    if (!v || v->image)
        return ACCT_INVALID;
    acct_domain *d = v->domain;
    acct_execution who;
    acct_rc rc = enter(d, ACCT_MIGRATE, &who);
    if (rc)
        return rc;
    uint64_t epoch = 0;
    if (acct_held(d))
        return leave(d, ACCT_BUSY);
    if (!same_actor(&v->who, &who) || !same_key(key, d->cfg.key))
        rc = ACCT_DENIED;
    else {
        rc = from_tx(ac_tx_visible(&d->store, &epoch));
        if (!rc && epoch != v->epoch)
            rc = ACCT_CONFLICT;
        if (!rc && out) {
            ac_scratch scratch;
            rc = from_image(ac_image_check(d->current, &d->checkpoint, &scratch));
            (void)ward_memzero(&scratch, sizeof(scratch));
            if (!rc)
                *out = d->checkpoint;
        }
    }
    return leave(d, rc);
}

acct_rc acct_migration_check(const acct_view *v, ac_domain key)
{
    return migration(v, key, NULL);
}

acct_rc acct_migration_ids(const acct_view *v, ac_domain key, ac_id_map *out)
{
    if (!out)
        return ACCT_INVALID;
    (void)ward_memzero(out, sizeof(*out));
    acct_rc rc = migration(v, key, out);
    if (rc)
        (void)ward_memzero(out, sizeof(*out));
    return rc;
}
