#include "api_disk.h"
#include "api_failure.h"
#include "api_fail_settings.h"
#include "ward_common.h"

#include <string.h>

#define LABEL (UINT64_C(1) << 63)
#define MAGIC UINT64_C(0x3230424b4c464341)
_Static_assert(8 * (4 + AC_ROWS * (36 + 5 * AC_FAIL_CAP) + 26 * AC_API_FAIL_CAP) <=
                   AC_API_FAIL_BYTES,
               "review extension limit");

static int same_domain(ac_domain a, ac_domain b)
{
    return a.root == b.root && a.ns == b.ns && a.id == b.id;
}

static int same_owner(ac_owner a, ac_owner b)
{
    return a.account == b.account && a.serial == b.serial && same_domain(a.domain, b.domain);
}

static ac_fail_target target(const ac_id_map *map, size_t i)
{
    const ac_subject *s = &map->rows[i];
    return (ac_fail_target){.owner = s->owner,
                            .uid = s->uid,
                            .credential = s->credential,
                            .binding = map->version.epoch,
                            .config = map->version.config,
                            .disabled = s->disabled,
                            .marked = s->marked};
}

static int matches(const ac_fail_ticket *t, const ac_fail_ticket *e)
{
    const ac_fail_target *a = &t->target, *b = &e->target;
    return t->scope == e->scope && t->request == e->request && t->source == e->source &&
           t->revision == e->revision && t->boot == e->boot && same_owner(a->owner, b->owner) &&
           a->credential == b->credential && a->binding == b->binding && a->config == b->config &&
           a->uid == b->uid && a->expired == b->expired && a->disabled == b->disabled &&
           a->marked == b->marked;
}

/* Explicit little-endian words. Only occupied rows, entries and receipts
 * travel on disk. Counts, selectors, domain and stable owners are checked
 * before each restored state is used by the reducer. */
typedef struct {
    const unsigned char *input;
    unsigned char *output;
    size_t size, pos;
    int bad;
} stream;

static uint64_t word(stream *w, uint64_t value, uint64_t max)
{
    if (w->bad || w->size - w->pos < 8) {
        w->bad = 1;
        return 0;
    }
    if (w->input)
        value = ad_unpack(w->input + w->pos);
    if (value > max) {
        w->bad = 1;
        return 0;
    }
    if (w->output)
        ad_pack(w->output + w->pos, value);
    w->pos += 8;
    return value;
}
#define U(x)                                                                                       \
    do {                                                                                           \
        (x) = word(w, (x), UINT64_MAX);                                                            \
    } while (0)
#define FLAG(x)                                                                                    \
    do {                                                                                           \
        (x) = (uint8_t)word(w, (x), 1);                                                            \
    } while (0)

static void owner(stream *w, ac_owner *o)
{
    U(o->domain.root);
    U(o->domain.ns);
    U(o->domain.id);
    U(o->serial);
    U(o->account);
}

static void state(stream *w, ac_fail_state *s)
{
    owner(w, &s->owner);
    ac_fail_policy *p = &s->policy;
    p->deny = (uint32_t)word(w, p->deny, AC_FAIL_CAP);
    FLAG(p->persistent);
    FLAG(p->even_deny_root);
    FLAG(p->root_override);
    U(p->interval);
    U(p->duration);
    U(p->root_duration);
    U(p->max_boots);
    U(p->max_wait);
    U(p->tolerance);
    U(s->at.boot);
    U(s->at.mono);
    U(s->at.wall);
    s->at.quality = (ac_fail_quality)word(w, (uint64_t)s->at.quality, AC_TIME_TRUSTED);
    U(s->config);
    U(s->revision);
    U(s->barrier);
    U(s->highest);
    U(s->seen);
    U(s->remaining);
    U(s->last_wall);
    U(s->unknown_boots);
    U(s->waited);
    FLAG(s->root);
    FLAG(s->fallback);
    FLAG(s->restricted);
    s->count = (uint32_t)word(w, s->count, AC_FAIL_CAP);
    for (uint32_t i = 0; i < s->count; ++i) {
        ac_fail_entry *e = &s->entries[i];
        U(e->request);
        U(e->source);
        U(e->boot);
        U(e->age);
        U(e->wall);
    }
}

static void receipt(stream *w, ac_api_fail_receipt *r)
{
    ac_fail_ticket *t = &r->ticket;
    ac_fail_target *a = &t->target;
    owner(w, &a->owner);
    U(a->binding);
    U(a->credential);
    U(a->config);
    a->uid = (uint32_t)word(w, a->uid, UINT32_MAX - 1);
    FLAG(a->disabled);
    FLAG(a->marked);
    FLAG(a->expired);
    t->scope = (ac_fail_scope)word(w, (uint64_t)t->scope, AC_RESET_FAILURE);
    U(t->boot);
    U(t->revision);
    U(t->request);
    U(t->source);
    U(r->grant);
    U(r->session);
    U(r->request);
    U(r->until);
    U(r->keep_until);
    r->phase = (acct_phase)word(w, (uint64_t)r->phase, ACCT_NEW);
    r->outcome = (ac_fail_outcome)word(w, (uint64_t)r->outcome, AC_FAIL_SUCCESS);
    FLAG(r->persistent);
}
#undef FLAG
#undef U

acct_rc ac_api_fail_encode(const ac_api_fail_book *book, unsigned char *bytes, size_t capacity,
                           size_t *length)
{
    if (!length)
        return ACCT_INVALID;
    *length = 0;
    if (!book || !bytes)
        return ACCT_INVALID;
    stream w = {.output = bytes, .size = capacity};
    word(&w, MAGIC, UINT64_MAX);
    word(&w, book->serial, INT64_MAX);
    uint64_t n = 0;
    for (size_t i = 0; i < AC_ROWS; ++i)
        n += book->rows[i].owner.account != 0;
    word(&w, n, AC_ROWS);
    for (size_t i = 0; i < AC_ROWS; ++i) {
        if (!book->rows[i].owner.account)
            continue;
        word(&w, i, AC_ROWS - 1);
        ac_fail_state temp = book->rows[i];
        state(&w, &temp);
    }
    n = 0;
    for (size_t i = 0; i < AC_API_FAIL_CAP; ++i)
        n += book->receipts[i].ticket.request != 0;
    word(&w, n, AC_API_FAIL_CAP);
    for (size_t i = 0; i < AC_API_FAIL_CAP; ++i) {
        if (!book->receipts[i].ticket.request)
            continue;
        ac_api_fail_receipt temp = book->receipts[i];
        receipt(&w, &temp);
    }
    if (w.bad)
        return ACCT_LIMIT;
    *length = w.pos;
    return ACCT_OK;
}

static int actor_number(const ac_api_fail_receipt *r, const ac_api_fail_receipt *other)
{
    return r->request == other->request && r->grant == other->grant &&
           r->session == other->session && r->ticket.source == other->ticket.source;
}

static size_t by_owner(const ac_id_map *map, ac_owner o)
{
    for (size_t i = 0; i < map->count; ++i)
        if (same_owner(map->rows[i].owner, o))
            return i;
    return AC_ROWS;
}

static int valid(const ac_api_fail_book *book, size_t pos, const ac_id_map *map)
{
    const ac_api_fail_receipt *r = &book->receipts[pos];
    const ac_fail_ticket *t = &r->ticket;
    const ac_fail_target *a = &t->target;
    if (!r->grant || !r->session || !r->request || !r->until || r->keep_until < r->until ||
        !t->boot || !t->source || !t->revision || !t->request || t->request > book->serial ||
        !same_domain(map->version.domain, a->owner.domain) || !a->owner.serial ||
        !a->owner.account || a->owner.account > map->version.issued ||
        a->owner.serial > a->binding || a->binding > map->version.epoch || !a->credential ||
        !a->config || a->expired ||
        (r->phase != ACCT_OLD && r->phase != ACCT_NEW && r->phase != ACCT_RESERVED) ||
        (r->phase != ACCT_NEW && r->outcome != AC_FAIL_NEUTRAL) ||
        (t->scope == AC_RESET_FAILURE && r->outcome != AC_FAIL_NEUTRAL) ||
        (t->scope == AC_FINAL_RESULT && r->phase == ACCT_NEW && r->outcome == AC_FAIL_NEUTRAL))
        return 0;
    for (size_t i = 0; i < pos; ++i)
        if (t->request == book->receipts[i].ticket.request || actor_number(r, &book->receipts[i]))
            return 0;
    size_t i = by_owner(map, a->owner);
    if (i == AC_ROWS)
        return r->phase != ACCT_RESERVED && a->binding < map->version.epoch;
    const ac_fail_state *s = &book->rows[i];
    if (!s->owner.account || t->boot > s->at.boot || s->policy.persistent != r->persistent ||
        ((!r->persistent || r->phase == ACCT_RESERVED) && t->boot != s->at.boot))
        return 0;
    if (t->target.binding == map->version.epoch || r->phase == ACCT_RESERVED) {
        ac_fail_ticket expected = *t;
        expected.target = target(map, i);
        if (!matches(t, &expected))
            return 0;
    }
    if (r->phase == ACCT_NEW) {
        if (t->request > s->highest || t->revision >= s->revision)
            return 0;
        uint64_t delta = s->highest - t->request;
        if (delta < 64 && !(s->seen & (UINT64_C(1) << delta)))
            return 0;
    }
    return 1;
}

acct_rc ac_api_fail_decode(ac_api_fail_book *book, const unsigned char *bytes, size_t length,
                           const ac_id_map *map)
{
    if (!book)
        return ACCT_INVALID;
    memset(book, 0, sizeof(*book));
    if (!bytes || !map || map->count > AC_ROWS)
        return ACCT_INVALID;
    stream w = {.input = bytes, .size = length};
    if (word(&w, 0, UINT64_MAX) != MAGIC)
        return ACCT_RECOVERY;
    book->serial = word(&w, 0, INT64_MAX);
    size_t n = (size_t)word(&w, 0, map->count), at = 0;
    for (size_t row = 0; row < n; ++row) {
        size_t i = (size_t)word(&w, 0, map->count - 1);
        if (w.bad || i < at)
            goto bad;
        at = i + 1;
        ac_fail_state *s = &book->rows[i];
        state(&w, s);
        ac_fail_view v;
        ac_fail_target current = target(map, i);
        if (w.bad || s->highest > book->serial ||
            ac_fail_query(s, &current, s->at, &v) != AC_FAIL_OK)
            goto bad;
    }
    n = (size_t)word(&w, 0, AC_API_FAIL_CAP);
    for (size_t i = 0; i < n; ++i) {
        receipt(&w, &book->receipts[i]);
        if (w.bad || !valid(book, i, map))
            goto bad;
    }
    if (!w.bad && w.pos == w.size)
        return ACCT_OK;
bad:
    (void)ward_memzero(book, sizeof(*book));
    return ACCT_RECOVERY;
}

acct_rc ac_api_fail_project(ac_api_fail_book *book, const ac_id_map *before, const ac_id_map *after)
{
    if (!book || !before || !after || before->count > AC_ROWS || after->count > AC_ROWS ||
        !same_domain(before->version.domain, after->version.domain))
        return ACCT_INVALID;
    /* The editor preserves survivor order and appends fresh identities.
     * Validate that invariant before in-place compaction. */
    for (size_t i = 0; i < after->count; ++i) {
        ac_owner o = after->rows[i].owner;
        size_t j = by_owner(before, o);
        if (j < i || (j == AC_ROWS && o.account <= before->version.issued))
            return ACCT_CONFLICT;
    }
    for (size_t i = 0; i < after->count; ++i) {
        size_t j = by_owner(before, after->rows[i].owner);
        if (j != AC_ROWS)
            book->rows[i] = book->rows[j];
        else
            book->rows[i] = (ac_fail_state){0};
    }
    for (size_t i = after->count; i < AC_ROWS; ++i)
        book->rows[i] = (ac_fail_state){0};
    for (size_t i = 0; i < AC_API_FAIL_CAP; ++i) {
        ac_api_fail_receipt *r = &book->receipts[i];
        if (r->phase == ACCT_RESERVED && r->ticket.target.binding != after->version.epoch)
            r->phase = ACCT_OLD;
    }
    return ACCT_OK;
}

static int same_policy(const ac_fail_policy *a, const ac_fail_policy *b)
{
    return a->deny == b->deny && a->persistent == b->persistent &&
           a->even_deny_root == b->even_deny_root && a->root_override == b->root_override &&
           a->interval == b->interval && a->duration == b->duration &&
           a->root_duration == b->root_duration && a->max_boots == b->max_boots &&
           a->max_wait == b->max_wait && a->tolerance == b->tolerance;
}

static acct_rc status(ac_fail_rc rc)
{
    switch (rc) {
    case AC_FAIL_OK:
        return ACCT_OK;
    case AC_FAIL_ARGUMENT:
        return ACCT_INVALID;
    case AC_FAIL_CORRUPT:
    case AC_FAIL_RESTRICT:
        return ACCT_RECOVERY;
    case AC_FAIL_LIMIT:
        return ACCT_LIMIT;
    case AC_FAIL_LOCKED:
        return ACCT_DENIED;
    default:
        return ACCT_CONFLICT;
    }
}

static uint64_t keep(const ac_api_store *s, uint64_t age)
{
    return UINT64_MAX - age < s->retention ? UINT64_MAX : age + s->retention;
}

static acct_id issue(const ac_api_store *s, const ac_api_fail_receipt *r)
{
    acct_id result;
    ad_pack(result.bytes, s->key.id);
    ad_pack(result.bytes + 8, LABEL | r->ticket.request);
    return result;
}

static int expired(const ac_api_fail_receipt *r, uint64_t age)
{
    return r->keep_until != UINT64_MAX && age >= r->keep_until;
}

static int mine(const ac_api_fail_receipt *r, const acct_actor *actor)
{
    return r->grant == actor->grant && r->session == actor->session &&
           r->ticket.source == actor->service &&
           r->ticket.scope == (actor->role == ACCT_FINALIZE ? AC_FINAL_RESULT : AC_RESET_FAILURE);
}

static acct_rc reserve(ac_api_store *s, const acct_actor *actor, size_t i, ac_api_fail_call *call,
                       ac_fail_time now)
{
    if (!call->request || call->until <= actor->now || call->until > actor->expires)
        return ACCT_INVALID;
    ac_api_fail_book *book = &s->failures;
    ac_fail_target current = target(&s->active.ids, i);
    ac_api_fail_receipt *slot = NULL;
    for (size_t j = 0; j < AC_API_FAIL_CAP; ++j) {
        ac_api_fail_receipt *r = &book->receipts[j];
        int stale = expired(r, actor->now);
        if (r->request == call->request && r->grant == actor->grant &&
            r->session == actor->session && r->ticket.source == actor->service) {
            if (stale)
                return ACCT_UNKNOWN;
            if (!mine(r, actor) || r->until != call->until ||
                !same_owner(current.owner, r->ticket.target.owner) || r->ticket.boot != now.boot)
                return ACCT_CONFLICT;
            call->event = (acct_failure){issue(s, r), r->ticket, r->outcome};
            return ACCT_OK;
        }
        if (!slot && (!r->request || stale))
            slot = r;
    }
    if (!slot || book->serial >= INT64_MAX)
        return ACCT_LIMIT;
    ac_fail_view view;
    acct_rc rc = status(ac_fail_query(&book->rows[i], &current, now, &view));
    if (rc != ACCT_OK)
        return rc;
    if (view.restricted)
        return ACCT_RECOVERY;
    ac_fail_ticket ticket = {.scope =
                                 actor->role == ACCT_FINALIZE ? AC_FINAL_RESULT : AC_RESET_FAILURE,
                             .target = current,
                             .boot = now.boot,
                             .revision = view.revision,
                             .request = ++book->serial,
                             .source = actor->service};
    *slot = (ac_api_fail_receipt){.grant = actor->grant,
                                  .session = actor->session,
                                  .request = call->request,
                                  .ticket = ticket,
                                  .until = call->until,
                                  .keep_until = keep(s, call->until),
                                  .persistent = book->rows[i].policy.persistent,
                                  .phase = ACCT_RESERVED};
    call->event = (acct_failure){issue(s, slot), ticket, AC_FAIL_NEUTRAL};
    return ad_save(s);
}

static acct_rc settle(ac_api_store *s, const acct_actor *actor, const ac_fail_policy *policy,
                      ac_fail_time now, ac_api_fail_call *call)
{
    const acct_failure *event = &call->event;
    uint64_t seq = ad_unpack(event->id.bytes + 8);
    if (ad_unpack(event->id.bytes) != s->key.id || !(seq & LABEL) || seq == LABEL)
        return ACCT_UNKNOWN;
    ac_api_fail_receipt *r = NULL;
    for (size_t i = 0; i < AC_API_FAIL_CAP; ++i)
        if (s->failures.receipts[i].ticket.request == (seq & ~LABEL))
            r = &s->failures.receipts[i];
    if (!r || !mine(r, actor) || expired(r, actor->now))
        return ACCT_UNKNOWN;
    /* Even a retained receipt for a deleted owner remains boot-scoped.
     * Do not wait for a maintenance checkpoint to invalidate its old ID. */
    if (!r->persistent && r->ticket.boot != now.boot)
        return ACCT_UNKNOWN;
    if (now.boot < r->ticket.boot || r->persistent != policy->persistent)
        return ACCT_CONFLICT;
    if (call->action == AFAIL_APPLY && (!matches(&r->ticket, &event->ticket) ||
                                        (r->phase == ACCT_NEW && event->outcome != r->outcome)))
        return ACCT_CONFLICT;
    acct_phase phase = r->phase;
    if (phase == ACCT_RESERVED && actor->now >= r->until)
        phase = ACCT_OLD;
    if (r->phase == ACCT_RESERVED && call->action != AFAIL_LOOKUP) {
        if (call->action == AFAIL_CANCEL || phase == ACCT_OLD) {
            phase = ACCT_OLD;
        } else {
            size_t i = by_owner(&s->active.ids, r->ticket.target.owner);
            if (i == AC_ROWS || !same_policy(policy, &s->failures.rows[i].policy) ||
                r->ticket.boot != now.boot)
                return ACCT_CONFLICT;
            ac_fail_state *st = &s->failures.rows[i];
            ac_fail_target current = target(&s->active.ids, i);
            ac_fail_rc applied;
            if (r->ticket.scope == AC_RESET_FAILURE) {
                if (event->outcome != AC_FAIL_NEUTRAL)
                    return ACCT_INVALID;
                applied = ac_fail_clear(st, &current, now, &r->ticket);
            } else {
                applied = ac_fail_step(st, &current, now, &r->ticket, event->outcome);
            }
            if (applied == AC_FAIL_IGNORED)
                phase = ACCT_OLD;
            else if (applied != AC_FAIL_OK)
                return status(applied);
            else {
                phase = ACCT_NEW;
                r->outcome = event->outcome;
            }
        }
        r->phase = phase;
        acct_rc rc = ad_save(s);
        if (rc != ACCT_OK)
            return rc;
    }
    call->result = (acct_result){event->id, r->ticket.target.binding, phase};
    return ACCT_OK;
}

/* Read all initialized rows under one domain lock. A reset changes only
 * this lock-local copy until the entire result and receipt are saved. */
acct_rc ad_failure_rows(ac_api_store *s, const acct_actor *actor, const ac_fail_policy *policy,
                        ac_fail_time now, ac_api_fail_report *out, int clear)
{
    if (!out || actor->role != (clear ? ACCT_FAIL_RESET : ACCT_FAIL_LIST))
        return ACCT_DENIED;
    if (clear) {
        for (size_t i = 0; i < AC_API_FAIL_CAP; ++i) {
            ac_api_fail_receipt *r = &s->failures.receipts[i];
            if (r->phase != ACCT_RESERVED)
                continue;
            if (actor->now < r->until)
                return ACCT_CONFLICT;
            r->phase = ACCT_OLD;
        }
    }
    for (size_t i = 0; i < s->active.ids.count; ++i) {
        ac_fail_state *row = &s->failures.rows[i];
        if (!row->owner.account)
            continue;
        if (!same_policy(policy, &row->policy) || (clear && row->at.boot != now.boot))
            return ACCT_CONFLICT;
        ac_fail_target current = target(&s->active.ids, i);
        ac_api_fail_item *item = &out->rows[out->count];
        acct_rc rc = status(ac_fail_query(row, &current, now, &item->view));
        if (rc)
            return rc;
        item->account = current.owner.account;
        ++out->count;
        if (!clear)
            continue;
        if (item->view.restricted)
            return ACCT_RECOVERY;
        if (s->failures.serial >= INT64_MAX)
            return ACCT_LIMIT;
        ac_fail_ticket ticket = {.scope = AC_RESET_FAILURE,
                                 .target = current,
                                 .boot = now.boot,
                                 .revision = item->view.revision,
                                 .request = ++s->failures.serial,
                                 .source = actor->service};
        rc = status(ac_fail_clear(row, &current, now, &ticket));
        if (rc)
            return rc;
    }
    return ACCT_OK;
}

static acct_rc execute(ac_api_store *s, const acct_actor *actor, const ac_fail_policy *policy,
                       ac_fail_time now, ac_api_fail_call *call)
{
    if (actor->now < s->watermark)
        return ACCT_CONFLICT;
    if (call->expected_epoch && s->active.ids.version.epoch != call->expected_epoch)
        return ACCT_CONFLICT;
    s->watermark = actor->now;
    if (call->action == AFAIL_LIST)
        return ad_failure_rows(s, actor, policy, now, call->report, 0);
    if (call->action == AFAIL_RESET_ALL)
        return ad_reset_failures(s, actor, policy, now, call);
    if (call->action == AFAIL_LOOKUP || call->action == AFAIL_CANCEL || call->action == AFAIL_APPLY)
        return settle(s, actor, policy, now, call);
    ac_id_snapshot selected;
    ac_id_result found = ac_id_read(&s->active.ids, call->name, &selected);
    if (found != AC_ID_OK)
        return found == AC_ID_MISSING ? ACCT_NOT_FOUND : ACCT_INVALID;
    size_t i = by_owner(&s->active.ids, selected.target.owner);
    if (i >= AC_ROWS)
        return ACCT_RECOVERY;
    ac_fail_target current = target(&s->active.ids, i);
    ac_fail_state *st = &s->failures.rows[i];
    if (!st->owner.account) {
        acct_rc rc = status(ac_fail_init(st, &current, policy, now));
        if (rc != ACCT_OK)
            return rc;
    } else if (!same_policy(policy, &st->policy)) {
        return ACCT_CONFLICT;
    }
    if (call->action == AFAIL_QUERY) {
        acct_rc rc = status(ac_fail_query(st, &current, now, &call->view));
        /* A query may have constructed a transient empty row just above.
         * Check the stored state and the sampled view under this same lock.
         * Only a completed clear/success advances both the watermark and
         * the barrier of a non-exempt empty row. */
        const ac_fail_view *v = &call->view;
        call->settled_empty = !rc && actor->role == ACCT_FAIL_ADMIN && st->highest &&
                              st->barrier == st->revision && !st->count &&
                              st->at.boot == now.boot && !v->count && !v->remaining && !v->locked &&
                              !v->permanent && !v->exempt && !v->disabled && !v->marked &&
                              !v->expired && !v->restricted && !v->clock_alert;
        return rc;
    }
    if (call->action == AFAIL_RESERVE)
        return reserve(s, actor, i, call, now);
    if (call->action != AFAIL_CHECKPOINT)
        return ACCT_INVALID;
    acct_rc rc = status(ac_fail_checkpoint(st, now));
    if (rc != ACCT_OK)
        return rc;
    for (size_t j = 0; j < AC_API_FAIL_CAP; ++j) {
        ac_api_fail_receipt *r = &s->failures.receipts[j];
        if (r->ticket.boot == now.boot || !same_owner(st->owner, r->ticket.target.owner))
            continue;
        if (!st->policy.persistent)
            *r = (ac_api_fail_receipt){0};
        else if (r->phase == ACCT_RESERVED)
            r->phase = ACCT_OLD;
    }
    return ad_save(s);
}

/* The monitor was sampled outside the writer. Resolve scope and owner and
 * replay the transition inside the same lock as the receipt publication. */
acct_rc ac_api_fail_run(ac_api_store *store, const acct_actor *actor, const ac_fail_policy *policy,
                        ac_fail_time now, ac_api_fail_call *call)
{
    int write =
        call->action != AFAIL_QUERY && call->action != AFAIL_LOOKUP && call->action != AFAIL_LIST;
    acct_rc rc = ad_enter(store, write);
    if (rc != ACCT_OK)
        return rc;
    rc = ad_load(store, write);
    /* Re-read fixed sources on the same pinned root under the data lock.
     * Never call the external principal or clock provider while holding it. */
    if (!rc && call->settings)
        rc = ac_api_fail_current_at(call->settings, store->dir);
    if (rc == ACCT_OK)
        rc = execute(store, actor, policy, now, call);
    return ad_leave(store, rc);
}
