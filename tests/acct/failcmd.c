#include "failcmd.h"
#include "domain_internal.h"
#include "ward_test.h"

#include <string.h>

#define S(text) ((ac_span){(text), sizeof(text) - 1})
static const ac_span files[AC_TABLES] = {S("root:x:0:0:::\na:x:42:10:::\nb:x:43:10:::"),
                                         S("root:!:::::::\na:!:::::::\nb:!:::::::"),
                                         S("root:x:0:\nusers:x:10:"), S("root:!::\nusers:!::")};
static const ac_span args[] = {S("faillock"), S("--user"), S("a"), S("--reset")};

typedef struct {
    acct_execution who;
    acct_domain *domain;
    ac_ledger *ledger;
    ac_failcmd route;
    ac_dispatch_profile profile;
    ac_id_snapshot subject;
    uint64_t epoch;
    ac_exec_grant grant;
    ac_ledger_event event;
    ac_ledger_config cfg;
    ac_ledger_image image;
    ac_ledger_anchor anchor;
    uint64_t boot;
    ac_fail_quality quality;
    ac_ledger_receipt saved[12];
    unsigned audit, stores, calls, seen, receipt_reads;
    int missing, revoked, rollback, lost, uncertain, after;
} fixture;

static acct_rc actor(void *ctx, acct_execution *out)
{
    fixture *f = ctx;
    *out = f->who;
    return ACCT_OK;
}

static acct_rc identify(void *ctx, const ac_id_snapshot *id, const acct_execution *who,
                        uint64_t epoch)
{
    fixture *f = ctx;
    if (who->role != ACCT_ADMIN)
        return ACCT_DENIED;
    f->subject = *id;
    f->epoch = epoch;
    return ACCT_OK;
}

static ac_exec_lookup clock_get(void *ctx, ac_fail_time *out)
{
    fixture *f = ctx;
    *out = (ac_fail_time){f->boot, f->who.now,
                          f->quality == AC_TIME_UNKNOWN ? 0 : 10000 + f->who.now, f->quality};
    return AC_EX_FOUND;
}

static ac_exec_lookup lookup(void *ctx, uint64_t request, ac_exec_grant *out)
{
    fixture *f = ctx;
    if (f->revoked || request != f->grant.scope.intent.request)
        return AC_EX_ABSENT;
    *out = f->grant;
    return AC_EX_FOUND;
}

static ac_exec_lookup observe(void *ctx, uint64_t request, ac_exec_sample *out,
                              ac_ledger_event *event)
{
    fixture *f = ctx;
    if (request != f->grant.scope.intent.request)
        return AC_EX_ABSENT;
    *event = f->event;
    (void)clock_get(f, &event->now);
    if (f->rollback)
        --event->now.mono;
    *out = (ac_exec_sample){.current = f->grant.scope,
                            .mono = event->now.mono,
                            .target_matches = 1,
                            .actor_matches = 1};
    return AC_EX_FOUND;
}

static ac_exec_lookup receipt(void *ctx, uint64_t id, uint64_t operation, ac_ledger_receipt *out)
{
    fixture *f = ctx;
    ++f->receipt_reads;
    if (id >= 12 || operation != id + 20)
        return AC_EX_UNAVAILABLE;
    if (!(f->seen & (1u << id)))
        return AC_EX_ABSENT;
    *out = f->saved[id];
    return AC_EX_FOUND;
}

static ac_store_result store(void *ctx, uint64_t old, const ac_ledger_image *next,
                             const ac_ledger_receipt *key)
{
    fixture *f = ctx;
    if (old != f->stores || !next || f->lost)
        return AC_STORE_UNCHANGED;
    if (f->uncertain)
        return AC_STORE_UNCERTAIN;
    if (key) {
        unsigned id = key->data[0];
        if (id >= 12 || (f->seen & (1u << id)))
            return AC_STORE_UNCHANGED;
        f->seen |= 1u << id;
        f->saved[id] = *key;
        ++f->audit;
    }
    f->anchor.generation = ++f->stores;
    f->anchor.image = f->image = *next;
    return f->after ? AC_STORE_UNCERTAIN : AC_STORE_DURABLE;
}

/* Deliberately return the single ledger even for the wrong subject. The
 * ledger must validate owner independently of the route chosen here. */
static acct_rc resolve(void *ctx, ac_owner owner, uint64_t id, ac_ledger **ledger,
                       uint64_t *operation)
{
    fixture *f = ctx;
    ++f->calls;
    if (!owner.serial || f->missing == 1)
        return ACCT_NOT_FOUND;
    *ledger = f->missing == 2 ? NULL : f->ledger;
    *operation = f->missing == 3 ? 0 : id + 20;
    return ACCT_OK;
}

static ac_exec_intent issue(fixture *f, ac_exec_use use, uint64_t request, uint64_t revision)
{
    const ac_subject *s = &f->subject.target;
    ac_exec_intent intent = {use, s->owner, request, request + 20};
    ac_exec_actor a = {.actor = s->owner,
                       .pid = 2,
                       .birth = 3,
                       .principal = 4,
                       .service = f->who.service,
                       .session = f->who.session,
                       .rgid = f->who.real_gid,
                       .egid = f->who.effective_gid};
    ++a.actor.serial;
    ac_exec_binding b = {intent,        a,          f->boot, f->epoch, f->subject.version.config,
                         s->credential, s->runtime, s->uid};
    f->grant = (ac_exec_grant){b, f->who.grant, 5, 70};
    ac_fail_target t = {.owner = s->owner,
                        .binding = s->runtime,
                        .credential = s->credential,
                        .config = f->subject.version.config,
                        .uid = s->uid,
                        .disabled = s->disabled,
                        .marked = s->marked};
    f->event = (ac_ledger_event){
        .target = t,
        .ticket = {use == AC_EXEC_ADMIN_CLEAR ? AC_RESET_FAILURE : AC_FINAL_RESULT, t, f->boot,
                   revision, request, a.service},
        .outcome = use == AC_EXEC_LOCAL_FINAL ? AC_FAIL_WRONG : AC_FAIL_NEUTRAL};
    return intent;
}

static int load_subject(fixture *f)
{
    acct_view *v = NULL;
    WARD_CHECK(!acct_snapshot(f->domain, NULL, &v));
    WARD_CHECK(!acct_bound_subject(f->domain, v, S("a"), f, identify));
    acct_view_drop(&v);
    return 0;
}

static int open_ledger(fixture *f, uint32_t deny, uint64_t max_wait)
{
    (void)issue(f, AC_EXEC_ADMIN_QUERY, 1, 1);
    ac_ledger_config cfg = {.ctx = f,
                            .owner = f->event.target,
                            .policy = {.persistent = 1,
                                       .deny = deny,
                                       .interval = 900,
                                       .duration = 0,
                                       .max_boots = 2,
                                       .max_wait = max_wait,
                                       .tolerance = 2},
                            .clock = clock_get,
                            .grant = lookup,
                            .observe = observe,
                            .receipt = receipt,
                            .publish = store};
    f->cfg = cfg;
    WARD_CHECK(!ac_ledger_create(&f->cfg, &f->ledger));
    return 0;
}

static int start_policy(fixture *f, uint32_t deny, uint64_t max_wait)
{
    *f = (fixture){.boot = 1,
                   .quality = AC_TIME_TRUSTED,
                   .who = {.grant = 7,
                           .service = 5,
                           .session = 6,
                           .now = 10,
                           .expires = 100,
                           .real_gid = 8,
                           .effective_gid = 9,
                           .role = ACCT_ADMIN}};
    acct_config cfg = {
        .key = {9, 8, 7}, .context = f, .current = actor, .retention = 50, .gshadow = 1};
    WARD_CHECK(!acct_open(&cfg, files, &f->domain));
    WARD_CHECK(!load_subject(f) && !open_ledger(f, deny, max_wait));
    f->route = (ac_failcmd){f->domain, f, resolve};
    f->profile =
        (ac_dispatch_profile){.domain = f->domain, .context = &f->route, .failure = ac_failcmd_run};
    ac_exec_intent a = issue(f, AC_EXEC_LOCAL_FINAL, 1, 1);
    WARD_CHECK(!ac_ledger_apply(f->ledger, &a) && f->audit == 1 && f->stores == 2);
    return 0;
}

static int start(fixture *f)
{
    return start_policy(f, 1, 500);
}

static int reload(fixture *f)
{
    ac_ledger_close(&f->ledger);
    WARD_CHECK(
        !ac_ledger_reload(&f->cfg, f->image.data, sizeof(f->image.data), &f->anchor, &f->ledger));
    return 0;
}

static void stop(fixture *f)
{
    ac_ledger_close(&f->ledger);
    acct_close(&f->domain);
}

static acct_rc run(fixture *f, size_t argc, uint64_t request, ac_dispatch_result *out)
{
    return ac_dispatch_run(&f->profile, args, argc, request, 70, out);
}

static int lifecycle(void)
{
    fixture f;
    WARD_CHECK(!start(&f));
    ac_dispatch_result out;
    (void)issue(&f, AC_EXEC_ADMIN_QUERY, 2, 2);
    WARD_CHECK(!run(&f, 3, 2, &out) && out.kind == AC_CMD_QUERY_FAILURE && out.failure.locked &&
               out.failure.permanent && out.failure.count == 1 && out.failure.revision == 2);
    WARD_CHECK(!run(&f, 3, 2, &out) && f.stores == 2 && f.audit == 1);
    WARD_CHECK(run(&f, 4, 2, &out) == ACCT_DENIED && !out.failure.revision);
    (void)issue(&f, AC_EXEC_ADMIN_CLEAR, 3, 2);
    WARD_CHECK(run(&f, 3, 3, &out) == ACCT_DENIED);
    WARD_CHECK(run(&f, 4, 4, &out) == ACCT_DENIED);
    WARD_CHECK(!run(&f, 4, 3, &out) && out.kind == AC_CMD_RESET_FAILURE && !out.failure.revision);
    WARD_CHECK(!run(&f, 4, 3, &out) && f.stores == 3 && f.audit == 2);
    ac_exec_intent old = issue(&f, AC_EXEC_LOCAL_FINAL, 4, 2);
    WARD_CHECK(ac_ledger_apply(f.ledger, &old) == AC_LEDGER_CONFLICT);
    (void)issue(&f, AC_EXEC_ADMIN_QUERY, 5, 3);
    WARD_CHECK(!run(&f, 3, 5, &out) && !out.failure.count && !out.failure.locked &&
               out.failure.revision == 3 && f.audit == 2);
    stop(&f);
    return 0;
}

static int restriction(void)
{
    fixture f;
    WARD_CHECK(!start_policy(&f, 5, 20));
    ac_dispatch_result out;
    f.boot = 2;
    f.quality = AC_TIME_UNKNOWN;
    f.who.now = 11;
    WARD_CHECK(!ac_ledger_tick(f.ledger));
    (void)issue(&f, AC_EXEC_ADMIN_QUERY, 2, 3);
    WARD_CHECK(!run(&f, 3, 2, &out) && out.failure.count == 1 && !out.failure.restricted &&
               out.failure.revision == 3);
    ac_exec_intent final = issue(&f, AC_EXEC_LOCAL_FINAL, 3, 3);
    f.after = 1;
    WARD_CHECK(ac_ledger_apply(f.ledger, &final) == AC_LEDGER_RECOVERY && f.audit == 2);
    f.after = 0;
    f.who.now = 21;
    WARD_CHECK(!reload(&f));
    unsigned writes = f.stores;
    (void)issue(&f, AC_EXEC_ADMIN_QUERY, 4, 4);
    WARD_CHECK(!run(&f, 3, 4, &out) && out.failure.restricted && out.failure.count == 2 &&
               out.failure.revision == 4);
    /* Fresh, authorized clearing must report a service restriction, without
     * losing the distinction from a revoked grant or disclosing a result. */
    (void)issue(&f, AC_EXEC_ADMIN_CLEAR, 5, 4);
    WARD_CHECK(run(&f, 4, 5, &out) == ACCT_RECOVERY && !out.kind && !out.failure.revision);
    unsigned receipts = f.receipt_reads;
    f.revoked = 1;
    WARD_CHECK(run(&f, 4, 5, &out) == ACCT_DENIED && !out.kind);
    f.revoked = 0;
    ++f.grant.scope.actor.session;
    WARD_CHECK(run(&f, 4, 5, &out) == ACCT_DENIED && f.receipt_reads == receipts);
    (void)issue(&f, AC_EXEC_ADMIN_CLEAR, 3, 3);
    WARD_CHECK(run(&f, 4, 3, &out) == ACCT_CONFLICT && !out.kind && !out.failure.revision);
    (void)issue(&f, AC_EXEC_LOCAL_FINAL, 3, 3);
    WARD_CHECK(ac_ledger_apply(f.ledger, &final) == AC_LEDGER_REPEATED);
    WARD_CHECK(f.stores == writes && f.audit == 2);
    f.who.now = 22;
    f.quality = AC_TIME_RESTORED;
    (void)issue(&f, AC_EXEC_ADMIN_CLEAR, 5, 4);
    WARD_CHECK(run(&f, 4, 5, &out) == ACCT_RECOVERY);
    WARD_CHECK(!ac_ledger_tick(f.ledger));
    f.quality = AC_TIME_TRUSTED;
    WARD_CHECK(!reload(&f) && f.stores == writes + 1);

    /* Clearing removes the outstanding clock debt. A lost response must
     * not clear a newer event when this same clear is retried later. */
    f.after = 1;
    WARD_CHECK(run(&f, 4, 5, &out) == ACCT_RECOVERY && !out.kind && f.audit == 3);
    f.after = 0;
    f.who.now = 50;
    f.quality = AC_TIME_UNKNOWN;
    WARD_CHECK(!reload(&f));
    (void)issue(&f, AC_EXEC_ADMIN_QUERY, 6, 5);
    WARD_CHECK(!run(&f, 3, 6, &out) && !out.failure.restricted && !out.failure.count &&
               out.failure.revision == 5);
    ac_exec_intent next = issue(&f, AC_EXEC_LOCAL_FINAL, 7, 5);
    WARD_CHECK(!ac_ledger_apply(f.ledger, &next) && f.audit == 4);
    writes = f.stores;
    receipts = f.receipt_reads;
    (void)issue(&f, AC_EXEC_ADMIN_CLEAR, 5, 4);
    f.revoked = 1;
    WARD_CHECK(run(&f, 4, 5, &out) == ACCT_DENIED && !out.kind);
    f.revoked = 0;
    ++f.grant.scope.epoch;
    WARD_CHECK(run(&f, 4, 5, &out) == ACCT_DENIED && !out.kind);
    --f.grant.scope.epoch;
    WARD_CHECK(f.receipt_reads == receipts);
    WARD_CHECK(!run(&f, 4, 5, &out) && out.kind == AC_CMD_RESET_FAILURE && !out.failure.count);
    WARD_CHECK(f.receipt_reads == receipts + 1 && f.audit == 4 && f.stores == writes);
    (void)issue(&f, AC_EXEC_ADMIN_QUERY, 8, 6);
    WARD_CHECK(!run(&f, 3, 8, &out) && out.failure.count == 1 && out.failure.revision == 6);
    stop(&f);
    return 0;
}

static int refusals(void)
{
    fixture f;
    WARD_CHECK(!start(&f));
    ac_dispatch_result out;
    (void)issue(&f, AC_EXEC_ADMIN_CLEAR, 2, 2);
    const ac_span other[] = {S("faillock"), S("--user"), S("b"), S("--reset")};
    WARD_CHECK(ac_dispatch_run(&f.profile, other, 4, 2, 70, &out) == ACCT_DENIED);
    WARD_CHECK(ac_dispatch_run(&f.profile, args, 4, 2, 69, &out) == ACCT_DENIED);
    WARD_CHECK(ac_dispatch_run(&f.profile, args, 4, 2, 10, &out) == ACCT_DENIED);
    WARD_CHECK(ac_dispatch_run(&f.profile, args, 4, 2, 101, &out) == ACCT_DENIED);
    f.who.role = ACCT_INSPECT;
    WARD_CHECK(run(&f, 4, 2, &out) == ACCT_DENIED);
    f.who.role = ACCT_ADMIN;
    f.who.now = 70;
    WARD_CHECK(run(&f, 4, 2, &out) == ACCT_DENIED);
    f.who.now = 100;
    WARD_CHECK(run(&f, 4, 2, &out) == ACCT_DENIED);
    stop(&f);
    WARD_CHECK(!start(&f));
    (void)issue(&f, AC_EXEC_ADMIN_CLEAR, 2, 2);
#define DIFFER(field)                                                                              \
    do {                                                                                           \
        ++f.field;                                                                                 \
        WARD_CHECK(run(&f, 4, 2, &out) == ACCT_DENIED && !out.failure.revision);                   \
        --f.field;                                                                                 \
    } while (0)
    DIFFER(grant.scope.actor.session);
    DIFFER(grant.scope.actor.service);
    DIFFER(grant.scope.actor.rgid);
    DIFFER(grant.scope.actor.egid);
    DIFFER(grant.scope.epoch);
    DIFFER(grant.serial);
    DIFFER(grant.expires);
    DIFFER(grant.scope.intent.operation);
    DIFFER(revoked);
    DIFFER(rollback);
#undef DIFFER
    for (int i = 1; i <= 3; ++i) {
        f.missing = i;
        WARD_CHECK(run(&f, 4, 2, &out) == (i == 1 ? ACCT_NOT_FOUND : ACCT_DENIED));
    }
    f.missing = 0;
    f.event.ticket.revision = 1;
    WARD_CHECK(run(&f, 4, 2, &out) == ACCT_CONFLICT);
    f.event.ticket.revision = 2;
    f.lost = 1;
    WARD_CHECK(run(&f, 4, 2, &out) == ACCT_IO);
    f.lost = 0;
    f.uncertain = 1;
    WARD_CHECK(run(&f, 4, 2, &out) == ACCT_RECOVERY);
    WARD_CHECK(f.stores == 2 && f.audit == 1);
    stop(&f);
    return 0;
}

static int edit(fixture *f, ac_change_kind kind, uint64_t request)
{
    acct_id id;
    WARD_CHECK(!acct_issue_op(f->domain, request, ACCT_ACCOUNTS, 70, &id));
    acct_view *v = NULL;
    WARD_CHECK(!acct_snapshot(f->domain, &id, &v));
    WARD_CHECK(acct_bound_subject(f->domain, v, S("a"), f, identify) == ACCT_INVALID);
    ac_change change = {.kind = kind, .name = S("a")};
    if (kind == AC_USER_CREATE) {
        change.id = 42;
        change.primary = 10;
    }
    acct_plan *plan = NULL;
    WARD_CHECK(!acct_prepare(f->domain, v, &change, 1, &plan));
    acct_view_drop(&v);
    ac_tx_result result;
    WARD_CHECK(!acct_apply(f->domain, &plan, &result) && result.outcome == AC_TX_NEW);
    return 0;
}

static int recreated(void)
{
    fixture f;
    WARD_CHECK(!start(&f));
    ac_dispatch_result out;
    (void)issue(&f, AC_EXEC_ADMIN_CLEAR, 2, 2);
    ac_exec_grant stale = f.grant;
    acct_view *before = NULL;
    WARD_CHECK(!acct_snapshot(f.domain, NULL, &before));
    ac_dispatch_failure call = {AC_CMD_RESET_FAILURE, S("a"), 42, f.epoch, 2, 70, NULL};
    ac_fail_view view;
    WARD_CHECK(!edit(&f, AC_USER_DROP, 10));
    WARD_CHECK(run(&f, 4, 2, &out) == ACCT_NOT_FOUND);
    WARD_CHECK(!edit(&f, AC_USER_CREATE, 11));
    WARD_CHECK(ac_failcmd_run(&f.route, before, &call, &view) == ACCT_CONFLICT && !view.revision);
    acct_view_drop(&before);
    WARD_CHECK(run(&f, 4, 2, &out) == ACCT_DENIED && f.audit == 1 && f.stores == 2);
    WARD_CHECK(!load_subject(&f));
    WARD_CHECK(f.subject.target.uid == 42 &&
               f.subject.target.owner.serial != stale.scope.intent.target.serial &&
               f.subject.target.owner.account != stale.scope.intent.target.account);
    ac_ledger_close(&f.ledger);
    f.stores = f.seen = f.audit = 0;
    WARD_CHECK(!open_ledger(&f, 1, 500));
    f.grant = stale;
    WARD_CHECK(run(&f, 4, 2, &out) == ACCT_DENIED);
    (void)issue(&f, AC_EXEC_ADMIN_QUERY, 3, 1);
    WARD_CHECK(!run(&f, 3, 3, &out) && !out.failure.count && !out.failure.locked && !f.audit);
    stop(&f);
    return 0;
}

static int scope(void)
{
    fixture f;
    WARD_CHECK(!start(&f));
    ac_exec_intent intent = issue(&f, AC_EXEC_ADMIN_CLEAR, 2, 2);
    ac_fail_view v;
    ac_ledger_scope s = {.owner = f.subject.target.owner,
                         .epoch = f.epoch,
                         .config = f.subject.version.config,
                         .credential = f.subject.target.credential,
                         .runtime = f.subject.target.runtime,
                         .grant = f.who.grant,
                         .service = f.who.service,
                         .session = f.who.session,
                         .observed = f.who.now,
                         .until = 70,
                         .uid = 42,
                         .rgid = f.who.real_gid,
                         .egid = f.who.effective_gid};
#define WRONG(field)                                                                               \
    do {                                                                                           \
        ++s.field;                                                                                 \
        WARD_CHECK(ac_ledger_admin(f.ledger, &intent, &s, &v) == AC_LEDGER_DENIED && !v.revision); \
        --s.field;                                                                                 \
    } while (0)
    WRONG(owner.account);
    WRONG(epoch);
    WRONG(config);
    WRONG(credential);
    WRONG(runtime);
    WRONG(uid);
    WRONG(disabled);
    WRONG(marked);
    WRONG(grant);
    WRONG(service);
    WRONG(session);
    WRONG(rgid);
    WRONG(egid);
    WRONG(observed);
    WRONG(until);
#undef WRONG
    WARD_CHECK(ac_ledger_admin(f.ledger, NULL, &s, &v) == AC_LEDGER_INVALID);
    WARD_CHECK(ac_ledger_admin(f.ledger, &intent, NULL, &v) == AC_LEDGER_INVALID);
    WARD_CHECK(ac_ledger_admin(f.ledger, &intent, &s, NULL) == AC_LEDGER_INVALID);
    intent.use = AC_EXEC_LOCAL_FINAL;
    WARD_CHECK(ac_ledger_admin(f.ledger, &intent, &s, &v) == AC_LEDGER_DENIED);
    WARD_CHECK(f.stores == 2 && f.audit == 1);
    stop(&f);
    return 0;
}

static int invalid(void)
{
    fixture f;
    WARD_CHECK(!start(&f));
    acct_view *v = NULL;
    WARD_CHECK(!acct_snapshot(f.domain, NULL, &v));
    ac_dispatch_failure call = {AC_CMD_QUERY_FAILURE, S("a"), 42, f.epoch, 2, 70, NULL};
    ac_fail_view out;
    WARD_CHECK(ac_failcmd_run(&f.route, v, &call, NULL) == ACCT_INVALID);
    WARD_CHECK(ac_failcmd_run(NULL, v, &call, &out) == ACCT_INVALID);
    WARD_CHECK(ac_failcmd_run(&f.route, NULL, &call, &out) == ACCT_INVALID);
    WARD_CHECK(ac_failcmd_run(&f.route, v, NULL, &out) == ACCT_INVALID);
    ++call.uid;
    WARD_CHECK(ac_failcmd_run(&f.route, v, &call, &out) == ACCT_CONFLICT);
    --call.uid;
    ++call.epoch;
    WARD_CHECK(ac_failcmd_run(&f.route, v, &call, &out) == ACCT_CONFLICT);
    --call.epoch;
    ++f.who.session;
    WARD_CHECK(ac_failcmd_run(&f.route, v, &call, &out) == ACCT_DENIED);
    --f.who.session;
    call.kind = AC_CMD_LIST_AGE;
    WARD_CHECK(ac_failcmd_run(&f.route, v, &call, &out) == ACCT_INVALID);
    call.kind = AC_CMD_QUERY_FAILURE;
    f.route.resolve = NULL;
    WARD_CHECK(ac_failcmd_run(&f.route, v, &call, &out) == ACCT_INVALID);
    WARD_CHECK(acct_bound_subject(f.domain, v, S(""), &f, identify) == ACCT_INVALID);
    WARD_CHECK(acct_bound_subject(f.domain, v, S("missing"), &f, identify) == ACCT_NOT_FOUND);
    WARD_CHECK(acct_bound_subject(f.domain, v, S("a"), &f, NULL) == ACCT_INVALID);
    WARD_CHECK(acct_bound_subject(f.domain, NULL, S("a"), &f, identify) == ACCT_INVALID);
    WARD_CHECK(acct_bound_subject(NULL, v, S("a"), &f, identify) == ACCT_INVALID);
    WARD_CHECK(acct_bound_subject(f.domain, v, S("a"), NULL, identify) == ACCT_INVALID);
    WARD_CHECK(!f.calls && f.audit == 1);
    acct_view_drop(&v);
    stop(&f);
    return 0;
}

int main(void)
{
    WARD_CHECK(!lifecycle());
    WARD_CHECK(!restriction());
    WARD_CHECK(!refusals());
    WARD_CHECK(!recreated());
    WARD_CHECK(!scope());
    WARD_CHECK(!invalid());
    return 0;
}
