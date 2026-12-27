#include "ledger_internal.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

struct ac_ledger {
    pthread_mutex_t mutex;
    ac_ledger_config cfg;
    ac_fail_state state;
    uint64_t generation;
    int blocked;
};

enum { HEADER = 256, ENTRY = 40 };
_Static_assert(AC_LEDGER_BYTES == HEADER + AC_FAIL_CAP * ENTRY, "checkpoint size");
_Static_assert(AC_LEDGER_KEY == 28 * 8, "receipt size");

/* All offsets are fixed. No cursor movements or allocations use lengths
 * from the checkpoint. Unused entries and reserved bytes must be zero. */
static void put(unsigned char *p, unsigned width, uint64_t n)
{
    for (unsigned i = 0; i < width; ++i)
        p[i] = (unsigned char)(n >> (8 * i));
}

static uint64_t get(const unsigned char *p, unsigned width)
{
    uint64_t n = 0;
    for (unsigned i = 0; i < width; ++i)
        n |= (uint64_t)p[i] << (8 * i);
    return n;
}

static void encode(const ac_fail_state *s, uint64_t generation, ac_ledger_image *out)
{
    unsigned char *p = out->data;
    memset(p, 0, AC_LEDGER_BYTES);
    memcpy(p, "AFL1", 4);
    put(p + 4, 2, 1);
    put(p + 6, 2, HEADER);
    put(p + 8, 4, AC_LEDGER_BYTES);
    put(p + 12, 4, s->count);
    put(p + 16, 8, s->owner.domain.ns);
    put(p + 24, 8, s->owner.domain.id);
    put(p + 32, 8, generation);
    put(p + 40, 8, s->owner.domain.root);
    put(p + 48, 8, s->owner.serial);
    put(p + 56, 8, s->owner.account);
    put(p + 64, 8, s->config);
    put(p + 72, 4, s->policy.deny);
    p[76] = s->policy.persistent;
    p[77] = s->policy.even_deny_root;
    p[78] = s->policy.root_override;
    p[79] = s->root;
    put(p + 80, 8, s->policy.interval);
    put(p + 88, 8, s->policy.duration);
    put(p + 96, 8, s->policy.root_duration);
    put(p + 104, 8, s->policy.max_boots);
    put(p + 112, 8, s->policy.max_wait);
    put(p + 120, 8, s->policy.tolerance);
    put(p + 128, 8, s->at.boot);
    put(p + 136, 8, s->at.mono);
    put(p + 144, 8, s->at.wall);
    p[152] = (unsigned char)s->at.quality;
    p[153] = s->fallback;
    p[154] = s->restricted;
    put(p + 160, 8, s->revision);
    put(p + 168, 8, s->barrier);
    put(p + 176, 8, s->highest);
    put(p + 184, 8, s->seen);
    put(p + 192, 8, s->remaining);
    put(p + 200, 8, s->last_wall);
    put(p + 208, 8, s->unknown_boots);
    put(p + 216, 8, s->waited);
    for (uint32_t i = 0; i < s->count; ++i) {
        unsigned char *slot = p + HEADER + i * ENTRY;
        const ac_fail_entry *e = &s->entries[i];
        put(slot, 8, e->request);
        put(slot + 8, 8, e->source);
        put(slot + 16, 8, e->boot);
        put(slot + 24, 8, e->age);
        put(slot + 32, 8, e->wall);
    }
}

/* Derive all invariant fields from the independently supplied policy and
 * owner. Exact canonical round trip also checks the magic, version, mode,
 * domain, generation, full policy, reserved bytes and every unused tail. */
static int decode(const ac_ledger_config *cfg, const unsigned char *p, uint64_t generation,
                  ac_fail_state *s)
{
    if (!generation || get(p + 12, 4) > AC_FAIL_CAP || p[152] > AC_TIME_TRUSTED)
        return 0;
    *s = (ac_fail_state){.owner = cfg->owner.owner,
                         .policy = cfg->policy,
                         .root = cfg->owner.uid == 0,
                         .config = cfg->owner.config};
    s->count = (uint32_t)get(p + 12, 4);
    s->at = (ac_fail_time){get(p + 128, 8), get(p + 136, 8), get(p + 144, 8),
                           p[152] == AC_TIME_TRUSTED ? AC_TIME_TRUSTED : AC_TIME_UNKNOWN};
    s->fallback = p[153];
    s->restricted = p[154];
    s->revision = get(p + 160, 8);
    /* Each publication can advance the logical revision by at most two
     * (expiry and boot or expiry and mutation). Both counters start at 1. */
    if (s->revision > generation && s->revision - generation >= generation)
        return 0;
    s->barrier = get(p + 168, 8);
    s->highest = get(p + 176, 8);
    s->seen = get(p + 184, 8);
    s->remaining = get(p + 192, 8);
    s->last_wall = get(p + 200, 8);
    s->unknown_boots = get(p + 208, 8);
    s->waited = get(p + 216, 8);
    for (uint32_t i = 0; i < s->count; ++i) {
        const unsigned char *slot = p + HEADER + i * ENTRY;
        s->entries[i] = (ac_fail_entry){get(slot, 8), get(slot + 8, 8), get(slot + 16, 8),
                                        get(slot + 24, 8), get(slot + 32, 8)};
    }
    ac_ledger_image canonical;
    encode(s, generation, &canonical);
    ac_fail_view view;
    return !memcmp(p, canonical.data, AC_LEDGER_BYTES) &&
           ac_fail_query(s, &cfg->owner, s->at, &view) == AC_FAIL_OK;
}

int ac_ledger_inspect(const ac_ledger_anchor *anchor, const ac_fail_target *owner,
                      ac_fail_state *out)
{
    const unsigned char *p = anchor->image.data;
    ac_ledger_config cfg = {.owner = *owner,
                            .policy = {.deny = (uint32_t)get(p + 72, 4),
                                       .persistent = p[76],
                                       .even_deny_root = p[77],
                                       .root_override = p[78],
                                       .interval = get(p + 80, 8),
                                       .duration = get(p + 88, 8),
                                       .root_duration = get(p + 96, 8),
                                       .max_boots = get(p + 104, 8),
                                       .max_wait = get(p + 112, 8),
                                       .tolerance = get(p + 120, 8)}};
    return decode(&cfg, p, anchor->generation, out);
}

static ac_ledger_rc from_failure(ac_fail_rc rc)
{
    switch (rc) {
    case AC_FAIL_OK:
        return AC_LEDGER_OK;
    case AC_FAIL_LIMIT:
        return AC_LEDGER_LIMIT;
    case AC_FAIL_LOCKED:
        return AC_LEDGER_LOCKED;
    case AC_FAIL_IGNORED:
        return AC_LEDGER_IGNORED;
    case AC_FAIL_RESTRICT:
        return AC_LEDGER_RESTRICTED;
    case AC_FAIL_CORRUPT:
        return AC_LEDGER_RECOVERY;
    case AC_FAIL_ARGUMENT:
        return AC_LEDGER_INVALID;
    default:
        return AC_LEDGER_CONFLICT; /* includes replay without a bound receipt */
    }
}

static ac_ledger_rc publish(ac_ledger *l, const ac_fail_state *next,
                            const ac_ledger_receipt *receipt)
{
    if (l->generation == UINT64_MAX)
        return AC_LEDGER_LIMIT;
    ac_ledger_image image;
    encode(next, l->generation + 1, &image);
    ac_store_result result = l->cfg.publish(l->cfg.ctx, l->generation, &image, receipt);
    if (result == AC_STORE_UNCHANGED)
        return AC_LEDGER_IO;
    if (result != AC_STORE_DURABLE) {
        l->blocked = 1;
        return AC_LEDGER_RECOVERY;
    }
    ++l->generation;
    l->state = *next;
    return AC_LEDGER_OK;
}

static ac_ledger_rc checkpoint(ac_ledger *l)
{
    ac_fail_time now = {0};
    if (l->cfg.clock(l->cfg.ctx, &now) != AC_EX_FOUND)
        return AC_LEDGER_IO;
    ac_fail_state next = l->state;
    ac_fail_rc rc = l->generation ? ac_fail_checkpoint(&next, now)
                                  : ac_fail_init(&next, &l->cfg.owner, &l->cfg.policy, now);
    if (rc != AC_FAIL_OK)
        return from_failure(rc);
    if (l->generation) {
        ac_ledger_image before, after;
        encode(&next, l->generation, &after);
        encode(&l->state, l->generation, &before);
        if (!memcmp(before.data, after.data, AC_LEDGER_BYTES))
            return AC_LEDGER_OK;
    }
    return publish(l, &next, NULL);
}

static ac_ledger_rc start(const ac_ledger_config *cfg, const unsigned char *bytes,
                          const ac_ledger_anchor *trusted, int tick, ac_ledger **out)
{
    if (!out)
        return AC_LEDGER_INVALID;
    *out = NULL;
    if (!cfg || !cfg->clock || !cfg->grant || !cfg->observe || !cfg->receipt || !cfg->publish)
        return AC_LEDGER_INVALID;
    ac_ledger *l = calloc(1, sizeof(*l));
    if (!l)
        return AC_LEDGER_LIMIT;
    if (pthread_mutex_init(&l->mutex, NULL)) {
        free(l);
        return AC_LEDGER_IO;
    }
    l->cfg = *cfg;
    if (trusted) {
        l->generation = trusted->generation;
        if (memcmp(bytes, trusted->image.data, AC_LEDGER_BYTES) ||
            !decode(cfg, bytes, l->generation, &l->state)) {
            ac_ledger_close(&l);
            return AC_LEDGER_RECOVERY;
        }
    }
    ac_ledger_rc rc = tick ? checkpoint(l) : AC_LEDGER_OK;
    if (rc != AC_LEDGER_OK)
        ac_ledger_close(&l);
    *out = l;
    return rc;
}

ac_ledger_rc ac_ledger_create(const ac_ledger_config *cfg, ac_ledger **out)
{
    return start(cfg, NULL, NULL, 1, out);
}

ac_ledger_rc ac_ledger_reload(const ac_ledger_config *cfg, const unsigned char *bytes, size_t n,
                              const ac_ledger_anchor *trusted, ac_ledger **out)
{
    if (!bytes || n != AC_LEDGER_BYTES || !trusted || bytes == trusted->image.data) {
        if (out)
            *out = NULL;
        return AC_LEDGER_RECOVERY;
    }
    return start(cfg, bytes, trusted, 1, out);
}

void ac_ledger_close(ac_ledger **ledger)
{
    if (ledger && *ledger) {
        (void)pthread_mutex_destroy(&(*ledger)->mutex);
        free(*ledger);
        *ledger = NULL;
    }
}

static ac_ledger_rc leave(ac_ledger *l, ac_ledger_rc rc)
{
    return pthread_mutex_unlock(&l->mutex) ? AC_LEDGER_RECOVERY : rc;
}

ac_ledger_rc ac_ledger_tick(ac_ledger *l)
{
    if (!l)
        return AC_LEDGER_INVALID;
    if (pthread_mutex_lock(&l->mutex))
        return AC_LEDGER_IO;
    return leave(l, l->blocked ? AC_LEDGER_RECOVERY : checkpoint(l));
}

static int owner_equal(ac_owner a, ac_owner b)
{
    return a.domain.root == b.domain.root && a.domain.ns == b.domain.ns &&
           a.domain.id == b.domain.id && a.serial == b.serial && a.account == b.account;
}

static int target_equal(const ac_fail_target *a, const ac_fail_target *b)
{
    return owner_equal(a->owner, b->owner) && a->uid == b->uid && a->config == b->config &&
           a->credential == b->credential && a->binding == b->binding && a->marked == b->marked &&
           a->disabled == b->disabled && a->expired == b->expired;
}

/* ac_exec_run performs both authorization checks. Keep the local request
 * context disjoint from application input, including the final outcome. */
typedef struct {
    const ac_ledger_config *cfg;
    ac_exec_grant grant;
    ac_ledger_event event;
    int sampled, writing, changed;
} call;

static ac_exec_lookup lookup(void *context, uint64_t request, ac_exec_grant *out)
{
    call *c = context;
    ac_exec_lookup rc = c->cfg->grant(c->cfg->ctx, request, out);
    if (rc == AC_EX_FOUND)
        c->grant = *out;
    return rc;
}

static ac_exec_lookup observe(void *context, uint64_t request, ac_exec_sample *out)
{
    call *c = context;
    ac_ledger_event event = {0};
    ac_exec_lookup rc = c->cfg->observe(c->cfg->ctx, request, out, &event);
    if (rc != AC_EX_FOUND)
        return rc;
    const ac_exec_binding *b = &out->current;
    const ac_fail_target *t = &event.target;
    if (event.now.boot != b->boot || event.now.mono != out->mono ||
        !owner_equal(t->owner, b->intent.target) || t->credential != b->credential ||
        t->uid != b->target_uid || t->binding != b->runtime || t->config != b->config ||
        t->marked > 1 || t->disabled > 1 || t->expired > 1)
        c->changed = 1;
    if (c->sampled && !target_equal(&event.target, &c->event.target))
        c->changed = 1;
    if (c->writing) {
        const ac_fail_ticket *ticket = &event.ticket;
        int clear = b->intent.use == AC_EXEC_ADMIN_CLEAR;
        if (ticket->request != request || ticket->source != b->actor.service ||
            ticket->boot != b->boot || !ticket->revision || !target_equal(&ticket->target, t) ||
            ticket->scope != (clear ? AC_RESET_FAILURE : AC_FINAL_RESULT) ||
            (clear && event.outcome != AC_FAIL_NEUTRAL) ||
            (event.outcome != AC_FAIL_NEUTRAL && event.outcome != AC_FAIL_WRONG &&
             event.outcome != AC_FAIL_SUCCESS) ||
            (c->sampled &&
             (ticket->revision != c->event.ticket.revision || event.outcome != c->event.outcome)))
            c->changed = 1;
    }
    c->event = event;
    c->sampled = 1;
    return rc;
}

/* Canonical audit and replay identity. The authorized epoch can move between
 * requests as concurrent errors merge. The original ticket revision, identity,
 * service, session and all non-failure versions must still match. Both UID
 * values are constrained to zero by the executor on these two write paths. */
static void bind_receipt(const call *c, ac_ledger_receipt *out)
{
    const ac_exec_binding *b = &c->grant.scope;
    const ac_exec_actor *a = &b->actor;
    const ac_owner *t = &b->intent.target;
    const ac_fail_target *target = &c->event.target;
    const uint64_t key[] = {b->intent.request,
                            b->intent.operation,
                            b->intent.use,
                            t->domain.root,
                            t->domain.ns,
                            t->domain.id,
                            t->serial,
                            t->account,
                            a->actor.serial,
                            a->actor.account,
                            a->pid,
                            a->birth,
                            a->principal,
                            a->service,
                            a->session,
                            a->rgid,
                            a->egid,
                            b->boot,
                            b->config,
                            b->credential,
                            b->runtime,
                            b->target_uid,
                            c->grant.serial,
                            c->grant.issued,
                            c->grant.expires,
                            c->event.ticket.revision,
                            c->event.outcome,
                            (uint64_t)target->marked | ((uint64_t)target->disabled << 1) |
                                ((uint64_t)target->expired << 2)};
    _Static_assert(sizeof(key) == AC_LEDGER_KEY, "binding width");
    for (size_t i = 0; i < sizeof(key) / sizeof(key[0]); ++i)
        put(out->data + 8 * i, 8, key[i]);
}

static ac_ledger_rc settle(ac_ledger *l, const call *c, const ac_fail_view *current)
{
    const ac_exec_intent *intent = &c->grant.scope.intent;
    const ac_ledger_event *event = &c->event;
    ac_ledger_receipt key, stored = {0};
    bind_receipt(c, &key);
    ac_exec_lookup found = l->cfg.receipt(l->cfg.ctx, intent->request, intent->operation, &stored);
    if (found == AC_EX_FOUND)
        return memcmp(key.data, stored.data, AC_LEDGER_KEY) ? AC_LEDGER_CONFLICT
                                                            : AC_LEDGER_REPEATED;
    if (found != AC_EX_ABSENT)
        return AC_LEDGER_IO;
    /* The caller has revalidated the grant, subject, ticket and clock.
     * A B4 restriction blocks fresh effects, not resolution of an earlier
     * durable result whose acknowledgement was lost. */
    if (current->restricted)
        return AC_LEDGER_RESTRICTED;
    ac_fail_state next = l->state;
    ac_fail_rc rc =
        intent->use == AC_EXEC_ADMIN_CLEAR
            ? ac_fail_clear(&next, &event->target, event->now, &event->ticket)
            : ac_fail_step(&next, &event->target, event->now, &event->ticket, event->outcome);
    if (rc != AC_FAIL_OK)
        return from_failure(rc);
    return publish(l, &next, &key);
}

static int matches_scope(const call *c, const ac_ledger_scope *s)
{
    const ac_exec_binding *b = &c->grant.scope;
    const ac_exec_actor *a = &b->actor;
    const ac_fail_target *t = &c->event.target;
    return owner_equal(s->owner, t->owner) && s->epoch == b->epoch && s->config == t->config &&
           s->credential == t->credential && s->runtime == t->binding && s->uid == t->uid &&
           s->disabled == t->disabled && s->marked == t->marked && s->grant == c->grant.serial &&
           s->service == a->service && s->session == a->session && s->rgid == a->rgid &&
           s->egid == a->egid && c->event.now.mono >= s->observed && s->until == c->grant.expires;
}

static ac_ledger_rc run(ac_ledger *l, const ac_exec_intent *intent, ac_fail_view *view,
                        const ac_ledger_scope *scope)
{
    if (!l || !intent)
        return AC_LEDGER_INVALID;
    ac_exec_intent bound = *intent;
    if ((bound.use != AC_EXEC_LOCAL_FINAL &&
         bound.use != (view ? AC_EXEC_ADMIN_QUERY : AC_EXEC_ADMIN_CLEAR)) ||
        !owner_equal(bound.target, l->cfg.owner.owner))
        return AC_LEDGER_DENIED;
    if (pthread_mutex_lock(&l->mutex))
        return AC_LEDGER_IO;
    if (l->blocked)
        return leave(l, AC_LEDGER_RECOVERY);
    /* A single-use executor per attempt. The durable receipt service and
     * reducer, not an in-process arrival-order counter, handle reordered IDs. */
    call c = {.cfg = &l->cfg, .writing = !view};
    ac_executor e = {.ctx = &c, .lookup = lookup, .observe = observe};
    ac_exec_rc auth = ac_exec_run(&e, &bound);
    if (auth != (bound.use == AC_EXEC_ADMIN_QUERY ? AC_EXEC_READ_CHECKED : AC_EXEC_WRITE_CHECKED))
        return leave(l, auth == AC_EXEC_IO ? AC_LEDGER_IO : AC_LEDGER_DENIED);
    if (scope && !matches_scope(&c, scope))
        return leave(l, AC_LEDGER_DENIED);
    if (c.changed || c.event.now.boot != l->state.at.boot ||
        c.event.target.config != l->state.config)
        return leave(l, AC_LEDGER_CONFLICT);
    ac_fail_view current;
    ac_fail_rc rc = ac_fail_query(&l->state, &c.event.target, c.event.now, &current);
    if (rc != AC_FAIL_OK)
        return leave(l, from_failure(rc));
    if (!view)
        return leave(l, settle(l, &c, &current));
    ac_ledger_rc result = leave(l, AC_LEDGER_OK);
    if (result == AC_LEDGER_OK)
        *view = current;
    return result;
}

ac_ledger_rc ac_ledger_execute(const ac_ledger_config *cfg, const ac_ledger_image *image,
                               const ac_ledger_anchor *anchor, const ac_exec_intent *intent,
                               const ac_ledger_scope *scope, ac_fail_view *query)
{
    ac_ledger *ledger = NULL;
    ac_ledger_rc rc = start(cfg, image->data, anchor, 0, &ledger);
    if (!rc)
        rc = run(ledger, intent, query, scope);
    ac_ledger_close(&ledger);
    return rc;
}

ac_ledger_rc ac_ledger_query(ac_ledger *l, const ac_exec_intent *intent, ac_fail_view *out)
{
    if (!out)
        return AC_LEDGER_INVALID;
    *out = (ac_fail_view){0};
    return run(l, intent, out, NULL);
}

ac_ledger_rc ac_ledger_apply(ac_ledger *l, const ac_exec_intent *intent)
{
    return run(l, intent, NULL, NULL);
}

ac_ledger_rc ac_ledger_admin(ac_ledger *l, const ac_exec_intent *intent,
                             const ac_ledger_scope *scope, ac_fail_view *out)
{
    if (!out)
        return AC_LEDGER_INVALID;
    *out = (ac_fail_view){0};
    if (!intent || !scope)
        return AC_LEDGER_INVALID;
    if (intent->use != AC_EXEC_ADMIN_QUERY && intent->use != AC_EXEC_ADMIN_CLEAR)
        return AC_LEDGER_DENIED;
    ac_ledger_scope fence = *scope;
    return run(l, intent, intent->use == AC_EXEC_ADMIN_QUERY ? out : NULL, &fence);
}
