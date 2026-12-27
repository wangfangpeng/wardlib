#include "ledger.h"
#include "ward_test.h"

#include <pthread.h>
#include <string.h>

/* Private in-memory CAS store with independent anchor and complete audit /
 * receipt slots. All callbacks run on the same serialized object. */
enum { SLOTS = 24 };
typedef enum { GOOD, BEFORE, LOST, AFTER } store_fault;
typedef struct {
    ac_exec_grant grant;
    ac_ledger_event event;
    ac_ledger_receipt result;
    int stored;
} request;
typedef struct {
    ac_fail_target current;
    ac_fail_time now;
    ac_ledger_image data;
    ac_ledger_anchor anchor;
    request slots[SLOTS];
    unsigned writes, reads, audit, receipt_reads;
    int no_clock, no_grant, no_sample, no_receipt, change;
    store_fault fault;
} fixture;

static ac_fail_time at(uint64_t t)
{
    return (ac_fail_time){1, t, 10000 + t, AC_TIME_TRUSTED};
}

static ac_exec_lookup clock_get(void *ctx, ac_fail_time *out)
{
    fixture *f = ctx;
    *out = f->now;
    return f->no_clock ? AC_EX_UNAVAILABLE : AC_EX_FOUND;
}

static ac_exec_lookup grant_get(void *ctx, uint64_t id, ac_exec_grant *out)
{
    fixture *f = ctx;
    if (!id || id >= SLOTS || f->no_grant)
        return AC_EX_ABSENT;
    *out = f->slots[id].grant;
    return AC_EX_FOUND;
}

static ac_exec_lookup observe(void *ctx, uint64_t id, ac_exec_sample *out, ac_ledger_event *event)
{
    fixture *f = ctx;
    if (f->no_sample)
        return AC_EX_UNAVAILABLE;
    const request *r = &f->slots[id];
    *out = (ac_exec_sample){
        .current = r->grant.scope, .mono = f->now.mono, .actor_matches = 1, .target_matches = 1};
    *event = r->event;
    event->target = f->current;
    event->now = f->now;
    ++f->reads;
    if (f->change && !(f->reads % 2)) {
        switch (f->change) {
        case 1:
            ++event->target.binding;
            break;
        case 2:
            event->target.expired = 1;
            break;
        case 3:
            ++event->ticket.revision;
            break;
        case 4:
            event->outcome = AC_FAIL_SUCCESS;
            break;
        case 5:
            ++out->current.actor.session;
            break;
        case 6:
            ++event->now.mono;
            break;
        default:
            ++event->now.boot;
            break;
        }
    }
    return AC_EX_FOUND;
}

static ac_exec_lookup receipt(void *ctx, uint64_t id, uint64_t op, ac_ledger_receipt *out)
{
    fixture *f = ctx;
    ++f->receipt_reads;
    if (f->no_receipt)
        return AC_EX_UNAVAILABLE;
    for (unsigned i = 1; i < SLOTS; ++i) {
        const request *r = &f->slots[i];
        if (r->stored && (id == i || op == 100 + i)) {
            *out = r->result;
            return AC_EX_FOUND;
        }
    }
    return AC_EX_ABSENT;
}

static ac_store_result publish(void *ctx, uint64_t old, const ac_ledger_image *image,
                               const ac_ledger_receipt *key)
{
    fixture *f = ctx;
    if (old != f->anchor.generation || f->fault == BEFORE)
        return AC_STORE_UNCHANGED;
    if (f->fault == LOST)
        return AC_STORE_UNCERTAIN;
    if (key) {
        unsigned id = key->data[0];
        if (!id || id >= SLOTS || f->slots[id].stored)
            return AC_STORE_UNCHANGED;
        f->slots[id].stored = 1;
        f->slots[id].result = *key;
        ++f->audit;
    }
    ++f->writes;
    f->anchor.generation = old + 1;
    f->data = f->anchor.image = *image;
    return f->fault == AFTER ? AC_STORE_UNCERTAIN : AC_STORE_DURABLE;
}

static ac_ledger_config setup(fixture *f)
{
    *f = (fixture){.current = {.owner = {{2, 3, 4}, 50, 8},
                               .binding = 9,
                               .credential = 6,
                               .config = 7,
                               .uid = 100},
                   .now = at(1)};
    return (ac_ledger_config){.ctx = f,
                              .owner = f->current,
                              .clock = clock_get,
                              .grant = grant_get,
                              .observe = observe,
                              .receipt = receipt,
                              .publish = publish,
                              .policy = {.persistent = 1,
                                         .interval = 900,
                                         .duration = 300,
                                         .deny = 5,
                                         .max_boots = 3,
                                         .max_wait = 1000,
                                         .tolerance = 1}};
}

static ac_exec_intent issue(fixture *f, unsigned id, ac_exec_use use, uint64_t revision)
{
    ac_exec_intent intent = {use, f->current.owner, id, 100 + id};
    ac_exec_actor actor = {f->current.owner, 11, 12, 13, 20 + id % 2, 30, 0, 0, 4, 5};
    ++actor.actor.serial;
    ac_exec_binding binding = {intent,
                               actor,
                               f->now.boot,
                               11,
                               f->current.config,
                               f->current.credential,
                               f->current.binding,
                               f->current.uid};
    request *r = &f->slots[id];
    r->grant = (ac_exec_grant){binding, id, 1, 100000};
    r->event.ticket =
        (ac_fail_ticket){use == AC_EXEC_ADMIN_CLEAR ? AC_RESET_FAILURE : AC_FINAL_RESULT,
                         f->current,
                         f->now.boot,
                         revision,
                         id,
                         actor.service};
    r->event.outcome = use == AC_EXEC_LOCAL_FINAL ? AC_FAIL_WRONG : AC_FAIL_NEUTRAL;
    return intent;
}

static ac_ledger_rc reload(fixture *f, const ac_ledger_config *cfg, ac_ledger **l)
{
    return ac_ledger_reload(cfg, f->data.data, AC_LEDGER_BYTES, &f->anchor, l);
}

static int lifecycle(void)
{
    fixture f;
    ac_ledger_config cfg = setup(&f);
    ac_ledger *l = NULL;
    WARD_CHECK(!ac_ledger_create(&cfg, &l));
    WARD_CHECK(l && f.writes == 1 && !f.audit);
    ac_exec_intent query = issue(&f, 21, AC_EXEC_ADMIN_QUERY, 0);
    ac_fail_view v;
    WARD_CHECK(!ac_ledger_query(l, &query, &v) && v.revision == 1 && !v.count);
    ac_exec_intent a = issue(&f, 1, AC_EXEC_LOCAL_FINAL, 1);
    ac_exec_intent b = issue(&f, 2, AC_EXEC_LOCAL_FINAL, 1);
    WARD_CHECK(!ac_ledger_query(l, &a, &v) && v.revision == 1 && f.writes == 1);
    WARD_CHECK(!ac_ledger_apply(l, &b));
    WARD_CHECK(!ac_ledger_apply(l, &a));
    WARD_CHECK(ac_ledger_apply(l, &a) == AC_LEDGER_REPEATED);
    WARD_CHECK(!ac_ledger_query(l, &query, &v) && v.count == 2 && f.audit == 2);
    f.slots[1].event.outcome = AC_FAIL_SUCCESS;
    WARD_CHECK(ac_ledger_apply(l, &a) == AC_LEDGER_CONFLICT);
    f.slots[1].event.outcome = AC_FAIL_WRONG;
    ++f.slots[1].grant.scope.actor.principal;
    WARD_CHECK(ac_ledger_apply(l, &a) == AC_LEDGER_CONFLICT);
    --f.slots[1].grant.scope.actor.principal;
    ac_exec_intent changed = issue(&f, 3, AC_EXEC_LOCAL_FINAL, v.revision);
    changed.operation = a.operation;
    f.slots[3].grant.scope.intent = changed;
    WARD_CHECK(ac_ledger_apply(l, &changed) == AC_LEDGER_CONFLICT && f.audit == 2);
    ac_exec_intent late = issue(&f, 4, AC_EXEC_LOCAL_FINAL, v.revision);
    ac_exec_intent success = issue(&f, 5, AC_EXEC_LOCAL_FINAL, v.revision);
    f.slots[5].event.outcome = AC_FAIL_SUCCESS;
    WARD_CHECK(!ac_ledger_apply(l, &success));
    WARD_CHECK(ac_ledger_apply(l, &late) == AC_LEDGER_CONFLICT);
    WARD_CHECK(!ac_ledger_query(l, &query, &v) && !v.count);
    for (unsigned i = 6; i <= 10; ++i) {
        a = issue(&f, i, AC_EXEC_LOCAL_FINAL, v.revision);
        WARD_CHECK(!ac_ledger_apply(l, &a));
    }
    ac_ledger_close(&l);
    WARD_CHECK(!l && !reload(&f, &cfg, &l));
    WARD_CHECK(ac_ledger_apply(l, &a) == AC_LEDGER_REPEATED);
    WARD_CHECK(!ac_ledger_query(l, &query, &v) && v.locked && v.remaining == 300);
    f.now = at(300);
    WARD_CHECK(!ac_ledger_query(l, &query, &v) && v.locked && v.remaining == 1);
    ac_exec_intent locked = issue(&f, 11, AC_EXEC_LOCAL_FINAL, v.revision);
    WARD_CHECK(ac_ledger_apply(l, &locked) == AC_LEDGER_LOCKED && f.audit == 8);
    f.now = at(301);
    WARD_CHECK(!ac_ledger_query(l, &query, &v) && !v.locked && !v.count && f.writes == 9);
    WARD_CHECK(ac_ledger_apply(l, &locked) == AC_LEDGER_CONFLICT);
    a = issue(&f, 12, AC_EXEC_LOCAL_FINAL, v.revision);
    WARD_CHECK(!ac_ledger_apply(l, &a));
    WARD_CHECK(!ac_ledger_query(l, &query, &v) && v.count == 1);
    f.current.disabled = f.current.marked = f.current.expired = 1;
    ac_exec_intent clear = issue(&f, 13, AC_EXEC_ADMIN_CLEAR, v.revision);
    WARD_CHECK(!ac_ledger_apply(l, &clear));
    WARD_CHECK(ac_ledger_apply(l, &clear) == AC_LEDGER_REPEATED);
    WARD_CHECK(!ac_ledger_query(l, &query, &v) && !v.count && v.disabled && v.marked && v.expired);
    WARD_CHECK(f.audit == 10 && f.writes == 11);
    ac_ledger_close(&l);
    return 0;
}

static int authority(void)
{
    fixture f;
    ac_ledger_config cfg = setup(&f);
    ac_ledger *l = NULL;
    WARD_CHECK(!ac_ledger_create(&cfg, &l));
    ac_exec_intent a = issue(&f, 1, AC_EXEC_LOCAL_FINAL, 1);
    ac_exec_intent query = issue(&f, 2, AC_EXEC_ADMIN_QUERY, 1);
    ac_exec_intent clear = issue(&f, 3, AC_EXEC_ADMIN_CLEAR, 1);
    ac_exec_intent pipe = issue(&f, 4, AC_EXEC_SELF_PIPE, 1);
    ac_fail_view v = {.count = 22};
    WARD_CHECK(ac_ledger_query(l, &pipe, &v) == AC_LEDGER_DENIED && !v.count);
    WARD_CHECK(ac_ledger_apply(l, &pipe) == AC_LEDGER_DENIED);
    WARD_CHECK(ac_ledger_apply(l, &query) == AC_LEDGER_DENIED);
    WARD_CHECK(ac_ledger_query(l, &clear, &v) == AC_LEDGER_DENIED);
    ++a.target.account;
    WARD_CHECK(ac_ledger_apply(l, &a) == AC_LEDGER_DENIED);
    --a.target.account;
    f.no_grant = 1;
    WARD_CHECK(ac_ledger_apply(l, &clear) == AC_LEDGER_DENIED);
    f.no_grant = 0;
    f.no_sample = 1;
    WARD_CHECK(ac_ledger_apply(l, &a) == AC_LEDGER_IO);
    f.no_sample = 0;
    f.no_receipt = 1;
    WARD_CHECK(ac_ledger_apply(l, &a) == AC_LEDGER_IO);
    f.no_receipt = 0;
    for (int i = 1; i <= 7; ++i) {
        f.change = i;
        f.reads = 0;
        WARD_CHECK(ac_ledger_apply(l, &a) == (i == 5 ? AC_LEDGER_DENIED : AC_LEDGER_CONFLICT));
    }
    f.change = 0;
    f.slots[3].grant.scope.actor.ruid = 10;
    WARD_CHECK(ac_ledger_apply(l, &clear) == AC_LEDGER_DENIED);
    f.slots[3].grant.scope.actor.ruid = 0;
    f.slots[3].event.outcome = AC_FAIL_WRONG;
    WARD_CHECK(ac_ledger_apply(l, &clear) == AC_LEDGER_CONFLICT);
    f.slots[3].event.outcome = AC_FAIL_NEUTRAL;
    f.slots[3].event.ticket.scope = AC_FINAL_RESULT;
    WARD_CHECK(ac_ledger_apply(l, &clear) == AC_LEDGER_CONFLICT);
    f.slots[1].event.outcome = AC_FAIL_NEUTRAL;
    WARD_CHECK(ac_ledger_apply(l, &a) == AC_LEDGER_IGNORED);
    f.slots[1].event.outcome = AC_FAIL_INVALID;
    WARD_CHECK(ac_ledger_apply(l, &a) == AC_LEDGER_CONFLICT);
#define ALTER(field)                                                                               \
    do {                                                                                           \
        a = issue(&f, 1, AC_EXEC_LOCAL_FINAL, 1);                                                  \
        ++f.slots[1].field;                                                                        \
        WARD_CHECK(ac_ledger_apply(l, &a) == AC_LEDGER_CONFLICT);                                  \
    } while (0)
    ALTER(event.ticket.target.owner.account);
    ALTER(event.ticket.target.owner.serial);
    ALTER(event.ticket.target.owner.domain.ns);
    ALTER(event.ticket.target.owner.domain.id);
    ALTER(event.ticket.target.owner.domain.root);
    ALTER(event.ticket.target.uid);
    ALTER(event.ticket.target.config);
    ALTER(event.ticket.target.credential);
    ALTER(event.ticket.target.binding);
    ALTER(event.ticket.target.marked);
    ALTER(event.ticket.target.disabled);
    ALTER(event.ticket.source);
    ALTER(event.ticket.request);
    ALTER(event.ticket.boot);
    ALTER(grant.scope.config);
    ALTER(grant.scope.credential);
    ALTER(grant.scope.target_uid);
#undef ALTER
    WARD_CHECK(f.writes == 1 && !f.audit);
    ac_ledger_close(&l);
    return 0;
}

typedef struct {
    ac_ledger *ledger;
    ac_exec_intent intent;
    ac_ledger_rc rc;
} job;

static void *apply_job(void *ctx)
{
    job *j = ctx;
    j->rc = ac_ledger_apply(j->ledger, &j->intent);
    return NULL;
}

static int concurrent(void)
{
    fixture f;
    ac_ledger_config cfg = setup(&f);
    ac_ledger *l = NULL;
    WARD_CHECK(!ac_ledger_create(&cfg, &l));
    job jobs[16];
    pthread_t threads[16];
    for (unsigned i = 0; i < 16; ++i) {
        jobs[i] = (job){l, issue(&f, 1 + i % 8, AC_EXEC_LOCAL_FINAL, 1), AC_LEDGER_INVALID};
    }
    for (unsigned i = 0; i < 16; ++i)
        WARD_CHECK(!pthread_create(&threads[i], NULL, apply_job, &jobs[i]));
    unsigned committed = 0, repeated = 0, locked = 0;
    for (unsigned i = 0; i < 16; ++i) {
        WARD_CHECK(!pthread_join(threads[i], NULL));
        committed += jobs[i].rc == AC_LEDGER_OK;
        repeated += jobs[i].rc == AC_LEDGER_REPEATED;
        locked += jobs[i].rc == AC_LEDGER_LOCKED;
    }
    WARD_CHECK(committed == 5 && repeated == 5 && locked == 6 && f.audit == 5 && f.writes == 6);
    ac_fail_view v;
    ac_exec_intent query = issue(&f, 21, AC_EXEC_ADMIN_QUERY, 1);
    WARD_CHECK(!ac_ledger_query(l, &query, &v) && v.locked && v.count == 5 && v.remaining == 300);
    ac_ledger_close(&l);
    return 0;
}

static int interruption(void)
{
    const store_fault faults[] = {BEFORE, LOST, AFTER};
    for (unsigned i = 0; i < 3; ++i) {
        fixture f;
        ac_ledger_config cfg = setup(&f);
        ac_ledger *l = NULL;
        WARD_CHECK(!ac_ledger_create(&cfg, &l));
        ac_exec_intent a = issue(&f, 1, AC_EXEC_LOCAL_FINAL, 1);
        ac_exec_intent query = issue(&f, 2, AC_EXEC_ADMIN_QUERY, 1);
        f.fault = faults[i];
        ac_fail_view v;
        WARD_CHECK(ac_ledger_apply(l, &a) == (i ? AC_LEDGER_RECOVERY : AC_LEDGER_IO));
        WARD_CHECK(f.audit == (i == 2));
        f.fault = GOOD;
        if (i) {
            WARD_CHECK(ac_ledger_query(l, &query, &v) == AC_LEDGER_RECOVERY && !v.revision);
            WARD_CHECK(ac_ledger_tick(l) == AC_LEDGER_RECOVERY);
            WARD_CHECK(ac_ledger_apply(l, &a) == AC_LEDGER_RECOVERY);
            ac_ledger_close(&l);
            WARD_CHECK(!reload(&f, &cfg, &l));
        }
        WARD_CHECK(!ac_ledger_query(l, &query, &v) && v.count == (i == 2));
        WARD_CHECK(ac_ledger_apply(l, &a) == (i == 2 ? AC_LEDGER_REPEATED : AC_LEDGER_OK));
        WARD_CHECK(f.audit == 1 && f.writes == 2);
        ac_ledger_close(&l);
    }
    return 0;
}

/* Keep the same boot, authorization and original ticket across an
 * uncertain publish. A prior boot supplies the unresolved clock debt. */
static int restricted_retry(void)
{
    for (int mode = 0; mode < 3; ++mode) {
        fixture f;
        ac_ledger_config cfg = setup(&f);
        cfg.policy.max_wait = 12;
        ac_ledger *l = NULL;
        WARD_CHECK(!ac_ledger_create(&cfg, &l));
        ac_exec_intent first = issue(&f, 1, AC_EXEC_LOCAL_FINAL, 1);
        WARD_CHECK(!ac_ledger_apply(l, &first));
        f.now = (ac_fail_time){2, 4, 0, AC_TIME_UNKNOWN};
        WARD_CHECK(!ac_ledger_tick(l));
        ac_exec_intent query = issue(&f, 21, AC_EXEC_ADMIN_QUERY, 0);
        ac_fail_view view;
        WARD_CHECK(!ac_ledger_query(l, &query, &view) && view.count == 1 && !view.restricted);
        ac_exec_intent exact = issue(&f, 2, AC_EXEC_LOCAL_FINAL, view.revision);
        f.fault = AFTER;
        WARD_CHECK(ac_ledger_apply(l, &exact) == AC_LEDGER_RECOVERY);
        WARD_CHECK(f.audit == 2 && f.writes == 4 && f.slots[2].stored);
        f.fault = GOOD;
        unsigned lookups = f.receipt_reads;
        WARD_CHECK(ac_ledger_apply(l, &exact) == AC_LEDGER_RECOVERY);
        WARD_CHECK(f.receipt_reads == lookups);
        ac_ledger_close(&l);
        /* Cross the wait bound on reload, on tick, or only in a read view. */
        if (mode == 0)
            f.now.mono = 13;
        WARD_CHECK(!reload(&f, &cfg, &l));
        f.now.mono = 13;
        if (mode == 1)
            WARD_CHECK(!ac_ledger_tick(l));
        WARD_CHECK(!ac_ledger_query(l, &query, &view) && view.restricted && view.count == 2);
        unsigned writes = f.writes;
        ac_ledger_image before = f.data;

        /* A revoked, stale or changed request must not even fetch a receipt. */
        f.no_grant = 1;
        WARD_CHECK(ac_ledger_apply(l, &exact) == AC_LEDGER_DENIED);
        f.no_grant = 0;
        f.slots[2].grant.expires = f.now.mono;
        WARD_CHECK(ac_ledger_apply(l, &exact) == AC_LEDGER_DENIED);
        f.slots[2].grant.expires = 100000;
        f.reads = 0;
        f.change = 5;
        WARD_CHECK(ac_ledger_apply(l, &exact) == AC_LEDGER_DENIED);
        f.change = 0;
        WARD_CHECK(ac_ledger_apply(l, &first) == AC_LEDGER_CONFLICT);
        WARD_CHECK(f.receipt_reads == lookups);

        unsigned samples = f.reads;
        WARD_CHECK(ac_ledger_apply(l, &exact) == AC_LEDGER_REPEATED);
        WARD_CHECK(f.reads == samples + 2 && f.receipt_reads == lookups + 1);
        f.slots[2].event.outcome = AC_FAIL_SUCCESS;
        WARD_CHECK(ac_ledger_apply(l, &exact) == AC_LEDGER_CONFLICT);
        f.slots[2].event.outcome = AC_FAIL_WRONG;
        ac_exec_intent collision = issue(&f, 3, AC_EXEC_LOCAL_FINAL, view.revision);
        collision.operation = f.slots[3].grant.scope.intent.operation = exact.operation;
        WARD_CHECK(ac_ledger_apply(l, &collision) == AC_LEDGER_CONFLICT);
        f.no_receipt = 1;
        WARD_CHECK(ac_ledger_apply(l, &exact) == AC_LEDGER_IO);
        f.no_receipt = 0;
        ac_exec_intent clear = issue(&f, 4, AC_EXEC_ADMIN_CLEAR, view.revision);
        ac_exec_intent fresh = issue(&f, 5, AC_EXEC_LOCAL_FINAL, view.revision);
        WARD_CHECK(ac_ledger_apply(l, &clear) == AC_LEDGER_RESTRICTED);
        WARD_CHECK(ac_ledger_apply(l, &fresh) == AC_LEDGER_RESTRICTED);
        WARD_CHECK(f.audit == 2 && f.writes == writes && !memcmp(&f.data, &before, sizeof(before)));

        /* Only the coordinator's trusted checkpoint may lift a durable B4
         * restriction. Persist the transient projection first in mode 2. */
        WARD_CHECK(!ac_ledger_tick(l));
        f.now = (ac_fail_time){2, 14, 10020, AC_TIME_RESTORED};
        WARD_CHECK(!ac_ledger_query(l, &query, &view) && view.restricted);
        WARD_CHECK(ac_ledger_apply(l, &clear) == AC_LEDGER_RESTRICTED);
        WARD_CHECK(!ac_ledger_tick(l));
        f.now.quality = AC_TIME_TRUSTED;
        writes = f.writes;
        ac_ledger_close(&l);
        WARD_CHECK(!reload(&f, &cfg, &l) && f.writes == writes);
        WARD_CHECK(!ac_ledger_query(l, &query, &view) && !view.restricted && view.count == 2);
        WARD_CHECK(ac_ledger_apply(l, &exact) == AC_LEDGER_REPEATED && f.writes == writes);
        WARD_CHECK(!ac_ledger_apply(l, &clear) && f.audit == 3 && f.writes == writes + 1);
        WARD_CHECK(!ac_ledger_query(l, &query, &view) && !view.count);
        ac_ledger_close(&l);
    }
    return 0;
}

static int boots(void)
{
    for (unsigned i = 0; i < 3; ++i) {
        fixture f;
        ac_ledger_config cfg = setup(&f);
        cfg.policy.persistent = i != 0;
        cfg.policy.max_boots = i == 2 ? 1 : 3;
        ac_ledger *l = NULL;
        WARD_CHECK(!ac_ledger_create(&cfg, &l));
        ac_exec_intent a = issue(&f, 1, AC_EXEC_LOCAL_FINAL, 1);
        WARD_CHECK(!ac_ledger_apply(l, &a));
        ac_ledger_close(&l);
        f.now = (ac_fail_time){2, 7, 0, AC_TIME_UNKNOWN};
        WARD_CHECK(!reload(&f, &cfg, &l));
        WARD_CHECK(f.writes == 3 && !ac_ledger_tick(l) && f.writes == 3);
        WARD_CHECK(ac_ledger_apply(l, &a) == AC_LEDGER_CONFLICT);
        ac_exec_intent query = issue(&f, 2, AC_EXEC_ADMIN_QUERY, 1);
        ac_fail_view v;
        WARD_CHECK(!ac_ledger_query(l, &query, &v) && v.count == (i != 0) && v.clock_alert);
        WARD_CHECK(v.restricted == (i == 2));
        if (i == 2) {
            ac_exec_intent b = issue(&f, 3, AC_EXEC_LOCAL_FINAL, v.revision);
            WARD_CHECK(ac_ledger_apply(l, &b) == AC_LEDGER_RESTRICTED);
            f.now = (ac_fail_time){2, 8, 10012, AC_TIME_RESTORED};
            WARD_CHECK(!ac_ledger_tick(l));
            WARD_CHECK(!ac_ledger_query(l, &query, &v) && !v.restricted && v.count == 1);
        }
        f.now.mono = 2;
        WARD_CHECK(ac_ledger_tick(l) == AC_LEDGER_RESTRICTED);
        WARD_CHECK(ac_ledger_query(l, &query, &v) == AC_LEDGER_RESTRICTED && !v.count);
        ac_ledger_close(&l);
    }
    return 0;
}

static int integrity(void)
{
    fixture f;
    ac_ledger_config cfg = setup(&f);
    ac_ledger *l = NULL;
    WARD_CHECK(!ac_ledger_create(&cfg, &l));
    ac_ledger_image prior = f.data;
    ac_exec_intent a = issue(&f, 1, AC_EXEC_LOCAL_FINAL, 1);
    WARD_CHECK(!ac_ledger_apply(l, &a));
    ac_ledger_close(&l);
    WARD_CHECK(ac_ledger_reload(&cfg, prior.data, AC_LEDGER_BYTES, &f.anchor, &l) ==
               AC_LEDGER_RECOVERY);
    WARD_CHECK(ac_ledger_reload(&cfg, NULL, AC_LEDGER_BYTES, &f.anchor, &l) == AC_LEDGER_RECOVERY);
    WARD_CHECK(ac_ledger_reload(&cfg, f.data.data, 1, &f.anchor, &l) == AC_LEDGER_RECOVERY);
    WARD_CHECK(ac_ledger_reload(&cfg, f.data.data, AC_LEDGER_BYTES + 1, &f.anchor, &l) ==
               AC_LEDGER_RECOVERY);
    WARD_CHECK(ac_ledger_reload(&cfg, f.data.data, AC_LEDGER_BYTES, NULL, &l) ==
               AC_LEDGER_RECOVERY);
    WARD_CHECK(ac_ledger_reload(&cfg, f.anchor.image.data, AC_LEDGER_BYTES, &f.anchor, &l) ==
               AC_LEDGER_RECOVERY);
    WARD_CHECK(!l);
    for (unsigned i = 0; i < AC_LEDGER_BYTES; ++i) {
        f.data.data[i] ^= 1;
        WARD_CHECK(reload(&f, &cfg, &l) == AC_LEDGER_RECOVERY && !l);
        f.data.data[i] ^= 1;
    }
    /* Both copies agree, but the schema, identity or state is invalid. */
    const unsigned offsets[] = {0,
                                4,
                                6,
                                8,
                                12,
                                16,
                                24,
                                32,
                                40,
                                48,
                                56,
                                64,
                                72,
                                76,
                                79,
                                80,
                                120,
                                152,
                                155,
                                160,
                                168,
                                184,
                                192,
                                232,
                                256,
                                264,
                                272,
                                296,
                                AC_LEDGER_BYTES - 1};
    for (unsigned i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
        unsigned pos = offsets[i];
        unsigned char original = f.data.data[pos];
        f.data.data[pos] = pos == 264 ? 0 : (unsigned char)(original ^ 0xff);
        f.anchor.image = f.data;
        WARD_CHECK(reload(&f, &cfg, &l) == AC_LEDGER_RECOVERY && !l);
        f.data.data[pos] = original;
        f.anchor.image = f.data;
    }
    ++cfg.owner.owner.account;
    WARD_CHECK(reload(&f, &cfg, &l) == AC_LEDGER_RECOVERY);
    --cfg.owner.owner.account;
    cfg.policy.duration++;
    WARD_CHECK(reload(&f, &cfg, &l) == AC_LEDGER_RECOVERY);
    cfg.policy.duration--;
    f.anchor.generation = 0;
    WARD_CHECK(reload(&f, &cfg, &l) == AC_LEDGER_RECOVERY);
    f.anchor.generation = UINT64_MAX;
    memset(f.data.data + 32, 0xff, 8);
    f.anchor.image = f.data;
    WARD_CHECK(!reload(&f, &cfg, &l));
    f.now = at(2);
    WARD_CHECK(ac_ledger_tick(l) == AC_LEDGER_LIMIT);
    ac_ledger_close(&l);
    return 0;
}

static int invalid(void)
{
    fixture f;
    ac_ledger_config cfg = setup(&f);
    ac_ledger *l = NULL;
    ac_fail_view v;
    WARD_CHECK(ac_ledger_create(NULL, &l) == AC_LEDGER_INVALID);
    WARD_CHECK(ac_ledger_create(&cfg, NULL) == AC_LEDGER_INVALID);
    WARD_CHECK(ac_ledger_tick(NULL) == AC_LEDGER_INVALID);
    WARD_CHECK(ac_ledger_query(NULL, NULL, &v) == AC_LEDGER_INVALID && !v.revision);
    WARD_CHECK(ac_ledger_query(NULL, NULL, NULL) == AC_LEDGER_INVALID);
    f.no_clock = 1;
    WARD_CHECK(ac_ledger_create(&cfg, &l) == AC_LEDGER_IO && !l);
    f.no_clock = 0;
    cfg.policy.deny = 0;
    WARD_CHECK(ac_ledger_create(&cfg, &l) == AC_LEDGER_INVALID && !l);
    cfg = setup(&f);
    WARD_CHECK(!ac_ledger_create(&cfg, &l));
    WARD_CHECK(ac_ledger_apply(l, NULL) == AC_LEDGER_INVALID);
    ac_ledger_close(&l);
    WARD_CHECK(ac_ledger_create(&cfg, &l) == AC_LEDGER_IO && !l);
    ac_ledger_close(&l);
    ac_ledger_close(NULL);
    return 0;
}

int main(void)
{
    WARD_CHECK(!lifecycle());
    WARD_CHECK(!authority());
    WARD_CHECK(!concurrent());
    WARD_CHECK(!interruption());
    WARD_CHECK(!restricted_retry());
    WARD_CHECK(!boots());
    WARD_CHECK(!integrity());
    WARD_CHECK(!invalid());
    return 0;
}
