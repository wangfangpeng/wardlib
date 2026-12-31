#include "archive_fixture.h"
#include "archive_ledger_fixture.h"
#include "archive_codec.h"

static int basic(int root)
{
    acct_execution who = {
        .grant = 1, .session = 2, .service = 3, .now = 10, .expires = 1000, .role = ACCT_ADMIN};
    acct_config cfg = {
        .key = {9, 8, 7}, .current = current, .context = &who, .retention = 20, .gshadow = 1};
    acct_domain *d = NULL;
    acct_id id;
    ac_fail_view view;
    WARD_CHECK(!acct_archive_open(&cfg, root, seed, &d));
    WARD_CHECK(!fixture_ledger(d, S("a"), &who, 1, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL, NULL, &id));
    WARD_CHECK(
        !fixture_ledger(d, S("a"), &who, 2, 10, 1, AC_EXEC_LOCAL_FINAL, AC_FAIL_WRONG, NULL, &id));
    WARD_CHECK(!acct_archive_close(&d) && !acct_archive_open(&cfg, root, NULL, &d));
    WARD_CHECK(!fixture_ledger(d, S("a"), &who, 0, 11, 0, AC_EXEC_ADMIN_QUERY, AC_FAIL_NEUTRAL,
                               &view, &id) &&
               view.count == 1);
    WARD_CHECK(!check_users(d, 3, 10) && !check_group(d, 0));
    WARD_CHECK(!acct_archive_close(&d));
    return 0;
}

typedef struct {
    acct_execution who;
    acct_config cfg;
    acct_domain *d;
    acct_id id;
    int root;
} fixture;

static int start_with_recipients(fixture *f, int root, uint64_t recipients)
{
    *f = (fixture){.who = {.grant = 4,
                           .session = 2,
                           .service = 3,
                           .now = 10,
                           .expires = 1000,
                           .role = ACCT_ADMIN},
                   .root = root};
    f->cfg = (acct_config){
        .key = {9, 8, 7}, .current = current, .context = &f->who, .retention = 1, .gshadow = 1};
    f->cfg.recipients = recipients;
    WARD_CHECK(!acct_archive_open(&f->cfg, root, seed, &f->d));
    return 0;
}

static int start(fixture *f, int root)
{
    return start_with_recipients(f, root, 0);
}

static int reopen(fixture *f)
{
    WARD_CHECK(!acct_archive_close(&f->d) && !acct_archive_open(&f->cfg, f->root, NULL, &f->d));
    return 0;
}

static int count(fixture *f, ac_span name, unsigned expected, uint64_t revision)
{
    uint64_t epoch = f->d->tx.epoch;
    ac_fail_view result;
    WARD_CHECK(!fixture_ledger(f->d, name, &f->who, 0, 99, 0, AC_EXEC_ADMIN_QUERY, AC_FAIL_NEUTRAL,
                               &result, &f->id));
    WARD_CHECK(result.count == expected && result.revision == revision && !f->id.number.number &&
               f->d->tx.epoch == epoch);
    return 0;
}

static ac_ledger_rc perform(fixture *f, ac_span name, uint64_t request, uint64_t ticket,
                            uint64_t revision, ac_fail_outcome outcome)
{
    ac_exec_use use = !ticket                      ? AC_EXEC_NONE
                      : outcome == AC_FAIL_NEUTRAL ? AC_EXEC_ADMIN_CLEAR
                                                   : AC_EXEC_LOCAL_FINAL;
    return fixture_ledger(f->d, name, &f->who, request, ticket, revision, use, outcome, NULL,
                          &f->id);
}

static int settlements(int root)
{
    fixture f;
    WARD_CHECK(!start(&f, root));
    WARD_CHECK(perform(&f, S("a"), 1, 11, 1, AC_FAIL_WRONG) == AC_LEDGER_CONFLICT);
    WARD_CHECK(!perform(&f, S("a"), 1, 0, 0, AC_FAIL_NEUTRAL));
    WARD_CHECK(perform(&f, S("a"), 2, 0, 0, AC_FAIL_NEUTRAL) == AC_LEDGER_CONFLICT);
    WARD_CHECK(!count(&f, S("a"), 0, 1));
    WARD_CHECK(!perform(&f, S("a"), 2, 11, 1, AC_FAIL_WRONG));
    WARD_CHECK(!reopen(&f) && !perform(&f, S("a"), 3, 10, 1, AC_FAIL_WRONG));
    WARD_CHECK(!count(&f, S("a"), 2, 3));
    WARD_CHECK(perform(&f, S("a"), 4, 12, 1, AC_FAIL_SUCCESS) == AC_LEDGER_CONFLICT);
    WARD_CHECK(!perform(&f, S("a"), 4, 12, 3, AC_FAIL_SUCCESS) && !reopen(&f));
    WARD_CHECK(!count(&f, S("a"), 0, 4));
    WARD_CHECK(perform(&f, S("a"), 5, 13, 3, AC_FAIL_WRONG) == AC_LEDGER_CONFLICT);
    WARD_CHECK(!perform(&f, S("a"), 5, 14, 4, AC_FAIL_WRONG));
    WARD_CHECK(!reopen(&f));
    WARD_CHECK(perform(&f, S("a"), 4, 12, 3, AC_FAIL_SUCCESS) == AC_LEDGER_REPEATED);
    WARD_CHECK(f.id.number.number == 4 && f.id.request == 4 && f.id.scope == ACCT_FAILURES);
    WARD_CHECK(perform(&f, S("a"), 6, 12, 3, AC_FAIL_WRONG) == AC_LEDGER_CONFLICT);
    WARD_CHECK(!count(&f, S("a"), 1, 5) && f.d->tx.epoch == 6);
    WARD_CHECK(perform(&f, S("a"), 6, 15, 4, AC_FAIL_NEUTRAL) == AC_LEDGER_CONFLICT);
    WARD_CHECK(!perform(&f, S("a"), 6, 15, 5, AC_FAIL_NEUTRAL));
    WARD_CHECK(!reopen(&f) && !count(&f, S("a"), 0, 6));
    WARD_CHECK(!perform(&f, S("a"), 7, 16, 6, AC_FAIL_WRONG) && !reopen(&f));
    WARD_CHECK(perform(&f, S("a"), 6, 15, 5, AC_FAIL_NEUTRAL) == AC_LEDGER_REPEATED);
    WARD_CHECK(f.id.number.number == 6 && f.d->tx.last_request == 7);
    acct_audit_record audit;
    WARD_CHECK(!acct_audit_lookup(f.d, f.id, &audit) && audit.kind == ACCT_AUDIT_FAILURE);
    WARD_CHECK(!count(&f, S("a"), 1, 7));
    WARD_CHECK(!acct_archive_close(&f.d));
    return 0;
}

static int edit(fixture *f, uint64_t request, const ac_change *batch, size_t n)
{
    acct_view *v = NULL;
    acct_plan *p = NULL;
    ac_tx_result result;
    WARD_CHECK(!acct_issue_op(f->d, request, ACCT_ACCOUNTS, 500, &f->id));
    WARD_CHECK(!acct_snapshot(f->d, &f->id, &v));
    WARD_CHECK(!acct_prepare(f->d, v, batch, n, &p));
    acct_view_drop(&v);
    WARD_CHECK(!acct_apply(f->d, &p, &result) && result.outcome == AC_TX_NEW);
    WARD_CHECK(!reopen(f));
    return 0;
}

static int identity(int root)
{
    fixture f;
    WARD_CHECK(!start(&f, root));
    WARD_CHECK(!perform(&f, S("a"), 1, 0, 0, AC_FAIL_NEUTRAL));
    WARD_CHECK(!perform(&f, S("a"), 2, 10, 1, AC_FAIL_WRONG));
    WARD_CHECK(!perform(&f, S("b"), 3, 0, 0, AC_FAIL_NEUTRAL));
    WARD_CHECK(!perform(&f, S("b"), 4, 10, 1, AC_FAIL_WRONG));
    WARD_CHECK(!perform(&f, S("b"), 5, 11, 2, AC_FAIL_WRONG));
    ledger_monitor m;
    WARD_CHECK(ledger_prepare(&m, f.d, S("a"), &f.who, 11, 2, AC_EXEC_LOCAL_FINAL, AC_FAIL_WRONG));
    const ac_change rename[] = {{.kind = AC_USER_NAME, .name = S("a"), .value = S("c")},
                                {.kind = AC_USER_ID, .name = S("c"), .id = 23}};
    WARD_CHECK(!edit(&f, 6, rename, 1) && !count(&f, S("c"), 1, 2));
    WARD_CHECK(f.d->tx.images[AC_TX_FAILURE].version == 6);
    m.grant.scope.epoch = f.d->tx.epoch;
    WARD_CHECK(ledger_call(f.d, S("c"), &m, 7, NULL, &f.id) == AC_LEDGER_DENIED);
    WARD_CHECK(perform(&f, S("c"), 7, 10, 1, AC_FAIL_WRONG) == AC_LEDGER_CONFLICT);
    WARD_CHECK(!edit(&f, 7, &rename[1], 1) && !count(&f, S("c"), 1, 2));
    WARD_CHECK(f.d->tx.images[AC_TX_FAILURE].version == 6);
    const ac_change replace[] = {{.kind = AC_USER_DROP, .name = S("c")},
                                 {.kind = AC_USER_CREATE, .name = S("c"), .id = 23, .primary = 10}};
    WARD_CHECK(!edit(&f, 8, replace, 2) && !count(&f, S("b"), 2, 3));
    WARD_CHECK(f.d->tx.images[AC_TX_FAILURE].version == 9);
    WARD_CHECK(ledger_call(f.d, S("c"), &m, 8, NULL, &f.id) == AC_LEDGER_DENIED);
    WARD_CHECK(perform(&f, S("c"), 8, 10, 1, AC_FAIL_WRONG) == AC_LEDGER_CONFLICT);
    ++f.who.now;
    WARD_CHECK(!perform(&f, S("c"), 9, 0, 0, AC_FAIL_NEUTRAL));
    WARD_CHECK(!reopen(&f) && !count(&f, S("c"), 0, 1));
    WARD_CHECK(!perform(&f, S("c"), 10, 10, 1, AC_FAIL_WRONG));
    WARD_CHECK(!reopen(&f) && !count(&f, S("c"), 1, 2) && !count(&f, S("b"), 2, 3));
    WARD_CHECK(!acct_archive_close(&f.d));
    return 0;
}

static int boot_call(fixture *f, ledger_monitor *m, int persistent, uint64_t boot, ac_exec_use use,
                     uint64_t ticket, uint64_t revision)
{
    WARD_CHECK(ledger_prepare(m, f->d, S("a"), &f->who, ticket, revision, use,
                              use == AC_EXEC_LOCAL_FINAL ? AC_FAIL_WRONG : AC_FAIL_NEUTRAL));
    m->source.policy.persistent = (uint8_t)persistent;
    m->source.policy.max_boots = 1;
    m->source.boot_floor = boot == 1 ? 0 : 10;
    m->grant.scope.boot = m->event.now.boot = m->event.ticket.boot = boot;
    m->grant.expires -= m->source.boot_floor;
    m->event.now.mono -= m->source.boot_floor;
    return 0;
}

static int boots(int root, int persistent, int unknown)
{
    fixture f;
    ledger_monitor m;
    ac_fail_view v;
    WARD_CHECK(!start(&f, root));
    WARD_CHECK(!boot_call(&f, &m, persistent, 1, AC_EXEC_NONE, 0, 0));
    WARD_CHECK(!ledger_call(f.d, S("a"), &m, 1, NULL, &f.id));
    WARD_CHECK(!boot_call(&f, &m, persistent, 1, AC_EXEC_LOCAL_FINAL, 10, 1));
    WARD_CHECK(!ledger_call(f.d, S("a"), &m, 2, NULL, &f.id) && !reopen(&f));
    WARD_CHECK(!boot_call(&f, &m, persistent, 1, AC_EXEC_ADMIN_QUERY, 33, 0));
    WARD_CHECK(!ledger_call(f.d, S("a"), &m, 0, &v, &f.id) && v.count == 1 && v.revision == 2);
    f.who.now = 13;
    WARD_CHECK(!boot_call(&f, &m, persistent, 2, AC_EXEC_ADMIN_QUERY, 33, 0));
    WARD_CHECK(ledger_call(f.d, S("a"), &m, 0, &v, &f.id) == AC_LEDGER_CONFLICT);
    WARD_CHECK(!v.count && !v.revision && f.d->tx.epoch == 3);
    WARD_CHECK(!boot_call(&f, &m, persistent, 2, AC_EXEC_NONE, 1, 0));
    if (unknown) {
        m.event.now.quality = AC_TIME_UNKNOWN;
        m.event.now.wall = 0;
    }
    WARD_CHECK(!ledger_call(f.d, S("a"), &m, 3, NULL, &f.id) && !reopen(&f));
    WARD_CHECK(!boot_call(&f, &m, persistent, 2, AC_EXEC_ADMIN_QUERY, 33, 0));
    if (unknown)
        m.event.now.quality = AC_TIME_RESTORED;
    WARD_CHECK(!ledger_call(f.d, S("a"), &m, 0, &v, &f.id));
    WARD_CHECK(v.count == (unsigned)persistent && v.revision == 3 && v.restricted == unknown &&
               f.d->tx.epoch == 4);
    if (unknown) {
        WARD_CHECK(!boot_call(&f, &m, persistent, 2, AC_EXEC_LOCAL_FINAL, 11, 3));
        WARD_CHECK(ledger_call(f.d, S("a"), &m, 4, NULL, &f.id) == AC_LEDGER_RESTRICTED);
        WARD_CHECK(!boot_call(&f, &m, persistent, 2, AC_EXEC_NONE, 1, 0));
        m.event.now.quality = AC_TIME_RESTORED;
        WARD_CHECK(!ledger_call(f.d, S("a"), &m, 4, NULL, &f.id) && !reopen(&f));
        WARD_CHECK(!boot_call(&f, &m, persistent, 2, AC_EXEC_ADMIN_QUERY, 33, 0));
        WARD_CHECK(!ledger_call(f.d, S("a"), &m, 0, &v, &f.id) && !v.restricted);
    }
    WARD_CHECK(!boot_call(&f, &m, persistent, 1, AC_EXEC_NONE, 1, 0));
    WARD_CHECK(ledger_call(f.d, S("a"), &m, 5, NULL, &f.id) == AC_LEDGER_RESTRICTED);
    WARD_CHECK(!boot_call(&f, &m, persistent, 2, AC_EXEC_LOCAL_FINAL, 10, 3));
    if (persistent) {
        WARD_CHECK(ledger_call(f.d, S("a"), &m, 5, NULL, &f.id) == AC_LEDGER_CONFLICT);
        WARD_CHECK(!boot_call(&f, &m, persistent, 2, AC_EXEC_LOCAL_FINAL, 11, 3));
    }
    WARD_CHECK(!ledger_call(f.d, S("a"), &m, 5, NULL, &f.id) && !reopen(&f));
    WARD_CHECK(!boot_call(&f, &m, persistent, 2, AC_EXEC_ADMIN_QUERY, 33, 0));
    WARD_CHECK(!ledger_call(f.d, S("a"), &m, 0, &v, &f.id));
    WARD_CHECK(v.count == 1u + (unsigned)persistent && v.revision == 4);
    WARD_CHECK(!acct_archive_close(&f.d));
    return 0;
}

static int temporary(int root)
{
    return boots(root, 0, 0);
}

static int persistent(int root)
{
    return boots(root, 1, 0);
}

static int restriction(int root)
{
    return boots(root, 1, 1);
}

static acct_rc memory_only(void *context, const ac_id_snapshot *subject, const acct_execution *who,
                           uint64_t epoch)
{
    (void)context;
    (void)subject;
    (void)who;
    (void)epoch;
    return ACCT_OK;
}

static int authority(int root)
{
    fixture f;
    ledger_monitor m;
    ac_fail_view result = {.count = 9};
    acct_view *view = NULL;
    WARD_CHECK(!start(&f, root) && !acct_snapshot(f.d, NULL, &view));
    WARD_CHECK(acct_bound_subject(f.d, view, S("a"), &m, memory_only) == ACCT_DENIED);
    WARD_CHECK(acct_issue_op(f.d, 1, ACCT_FAILURES, 100, &f.id) == ACCT_INVALID);
    WARD_CHECK(ledger_prepare(&m, f.d, S("a"), &f.who, 10, 1, AC_EXEC_LOCAL_FINAL, AC_FAIL_WRONG));
    const ac_exec_intent *intent = &m.grant.scope.intent;
    WARD_CHECK(acct_archive_ledger(f.d, view, S("a"), &m.source, NULL, 1, &result, &f.id) ==
                   AC_LEDGER_INVALID &&
               !result.count);
    WARD_CHECK(acct_archive_ledger(f.d, view, S("a"), NULL, intent, 1, NULL, &f.id) ==
               AC_LEDGER_INVALID);
    WARD_CHECK(acct_archive_ledger(f.d, view, S("a"), &m.source, intent, 1, NULL, NULL) ==
               AC_LEDGER_INVALID);
    WARD_CHECK(perform(&f, S("a"), 0, 0, 0, AC_FAIL_NEUTRAL) == AC_LEDGER_INVALID);
    WARD_CHECK(!perform(&f, S("a"), 1, 0, 0, AC_FAIL_NEUTRAL));
    WARD_CHECK(acct_archive_ledger(f.d, view, S("a"), &m.source, intent, 2, NULL, &f.id) ==
               AC_LEDGER_CONFLICT);
    acct_view_drop(&view);
    WARD_CHECK(acct_snapshot(f.d, &f.id, &view) != ACCT_OK && !view);
    WARD_CHECK(
        !ledger_prepare(&m, f.d, S("missing"), &f.who, 10, 1, AC_EXEC_LOCAL_FINAL, AC_FAIL_WRONG));
    WARD_CHECK(!fixture_ledger(f.d, S("a"), &f.who, 0, 50, 0, AC_EXEC_LOCAL_FINAL, AC_FAIL_NEUTRAL,
                               &result, &f.id) &&
               result.revision == 1);
    WARD_CHECK(
        !fixture_ledger(f.d, S("a"), &f.who, 2, 1, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL, NULL, &f.id) &&
        !f.id.number.number);
    WARD_CHECK(perform(&f, S("a"), 1, 10, 1, AC_FAIL_WRONG) == AC_LEDGER_CONFLICT);
#define REJECT(action, expected)                                                                   \
    do {                                                                                           \
        WARD_CHECK(                                                                                \
            ledger_prepare(&m, f.d, S("a"), &f.who, 10, 1, AC_EXEC_LOCAL_FINAL, AC_FAIL_WRONG));   \
        action;                                                                                    \
        WARD_CHECK(ledger_call(f.d, S("a"), &m, 2, NULL, &f.id) == (expected) &&                   \
                   !f.id.number.number);                                                           \
    } while (0)
    REJECT(m.source.clock = NULL, AC_LEDGER_INVALID);
    REJECT(m.source.grant = NULL, AC_LEDGER_INVALID);
    REJECT(m.source.observe = NULL, AC_LEDGER_INVALID);
    REJECT(m.time_status = AC_EX_UNAVAILABLE, AC_LEDGER_IO);
    REJECT(m.source.owner.domain.id++, AC_LEDGER_DENIED);
    REJECT(m.source.owner.domain.ns++, AC_LEDGER_DENIED);
    REJECT(m.source.owner.domain.root++, AC_LEDGER_DENIED);
    REJECT(m.source.owner.account++, AC_LEDGER_DENIED);
    REJECT(m.source.boot_floor = 11, AC_LEDGER_DENIED);
    REJECT(m.event.now.mono--, AC_LEDGER_DENIED);
    REJECT(m.event.now.mono = f.who.expires, AC_LEDGER_DENIED);
    REJECT(m.grant.scope.actor.actor.serial++, AC_LEDGER_DENIED);
    REJECT(m.grant.scope.actor.service++, AC_LEDGER_DENIED);
    REJECT(m.grant.scope.actor.session++, AC_LEDGER_DENIED);
    REJECT(m.grant.scope.epoch++, AC_LEDGER_DENIED);
    REJECT(m.grant.serial++, AC_LEDGER_DENIED);
    REJECT(m.source.policy.persistent = 0, AC_LEDGER_RECOVERY);
    REJECT(m.revoke = &f.who, AC_LEDGER_DENIED);
#undef REJECT
    WARD_CHECK(!reopen(&f) && !count(&f, S("a"), 0, 1));
    WARD_CHECK(!perform(&f, S("a"), 2, 10, 1, AC_FAIL_WRONG));
    WARD_CHECK(acct_snapshot(f.d, &f.id, &view) == ACCT_DENIED && !view);
    WARD_CHECK(ledger_prepare(&m, f.d, S("a"), &f.who, 11, 2, AC_EXEC_LOCAL_FINAL, AC_FAIL_WRONG));
    m.grant.scope.intent.operation = 110;
    WARD_CHECK(ledger_call(f.d, S("a"), &m, 3, NULL, &f.id) == AC_LEDGER_CONFLICT);
    WARD_CHECK(!acct_archive_close(&f.d));
    WARD_CHECK(!acct_open(&f.cfg, seed, &f.d));
    WARD_CHECK(perform(&f, S("a"), 1, 0, 0, AC_FAIL_NEUTRAL) == AC_LEDGER_DENIED);
    acct_close(&f.d);
    return 0;
}

static int delivered(fixture *f, acct_id id)
{
    acct_event event;
    f->who.role = ACCT_DELIVER;
    f->who.recipient = 1;
    WARD_CHECK(!acct_notify_next(f->d, &event) && event.operation == id.number.number);
    WARD_CHECK(event.changed_tables == ACCT_FAILURE_BIT && !acct_notify_ack(f->d, &event));
    WARD_CHECK(acct_notify_next(f->d, &event) == ACCT_UNKNOWN && !event.operation);
    f->who.role = ACCT_ADMIN;
    f->who.recipient = 0;
    return 0;
}

static int retention(int root)
{
    _Static_assert(AC_BOOK_RECEIPTS == 64, "review settlement receipt boundary");
    fixture f;
    WARD_CHECK(!start_with_recipients(&f, root, 1));
    WARD_CHECK(!perform(&f, S("a"), 1, 0, 0, AC_FAIL_NEUTRAL));
    WARD_CHECK(!delivered(&f, f.id));
    acct_id last = {0};
    for (uint64_t n = 1; n <= AC_BOOK_RECEIPTS; ++n) {
        ++f.who.now;
        WARD_CHECK(!perform(&f, S("a"), n + 1, n, n, AC_FAIL_SUCCESS));
        last = f.id;
        if (n >= 63) {
            WARD_CHECK(!reopen(&f) && !count(&f, S("a"), 0, n + 1));
            WARD_CHECK(f.d->tx.epoch == n + 2 && last.number.number == n + 1);
            WARD_CHECK(ac_archive_books(f.d)[f.d->tx.epoch & 1u].used == n);
        }
        if (n < AC_BOOK_RECEIPTS)
            WARD_CHECK(!delivered(&f, last));
    }
    /* The 65th distinct settlement must allocate neither number nor event.
     * The first business receipt expired but its settlement key survived. */
    WARD_CHECK(perform(&f, S("a"), 66, 65, 65, AC_FAIL_WRONG) == AC_LEDGER_LIMIT);
    WARD_CHECK(!f.id.number.number && f.d->tx.last_request == 65 && f.d->tx.issued == 65);
    WARD_CHECK(!reopen(&f) && !acct_recover(f.d) && !count(&f, S("a"), 0, 65));
    WARD_CHECK(f.d->tx.epoch == 66 && ac_archive_books(f.d)[0].used == 64);
    WARD_CHECK(perform(&f, S("a"), 2, 1, 1, AC_FAIL_SUCCESS) == AC_LEDGER_REPEATED &&
               f.id.number.number == 2 && f.id.request == 2);
    ac_tx_result result;
    WARD_CHECK(acct_lookup(f.d, f.id, &result) == ACCT_UNKNOWN);
    WARD_CHECK(!acct_lookup(f.d, last, &result) && result.outcome == AC_TX_NEW &&
               result.pending == 1 && result.epoch == 66);
    acct_audit_record audit;
    WARD_CHECK(!acct_audit_lookup(f.d, last, &audit) && audit.kind == ACCT_AUDIT_FAILURE &&
               audit.operation == 65 && audit.epoch == 66);
    WARD_CHECK(!delivered(&f, last) && !reopen(&f));
    WARD_CHECK(!acct_lookup(f.d, last, &result) && !result.pending);

    /* Ordinary slots can be reused, and initialization consumes no key.
     * A second account cannot get a fresh settlement budget in this domain. */
    ++f.who.now;
    WARD_CHECK(!perform(&f, S("b"), 66, 0, 0, AC_FAIL_NEUTRAL));
    WARD_CHECK(f.id.number.number == 66 && !delivered(&f, f.id));
    WARD_CHECK(perform(&f, S("b"), 67, 1, 1, AC_FAIL_WRONG) == AC_LEDGER_LIMIT);
    WARD_CHECK(!f.id.number.number && !reopen(&f) && !count(&f, S("b"), 0, 1));
    WARD_CHECK(!count(&f, S("a"), 0, 65) && f.d->tx.epoch == 67 && f.d->tx.issued == 66);
    WARD_CHECK(ac_archive_books(f.d)[1].used == 64);
    WARD_CHECK(perform(&f, S("a"), 65, 64, 64, AC_FAIL_SUCCESS) == AC_LEDGER_REPEATED &&
               f.id.number.number == last.number.number && f.id.request == last.request);
    WARD_CHECK(!acct_archive_close(&f.d));
    return 0;
}

static int proof(int root)
{
    fixture f;
    WARD_CHECK(!start(&f, root));
    WARD_CHECK(!perform(&f, S("a"), 1, 0, 0, AC_FAIL_NEUTRAL));
    WARD_CHECK(!perform(&f, S("a"), 2, 10, 1, AC_FAIL_NEUTRAL));
    WARD_CHECK(!perform(&f, S("a"), 3, 11, 2, AC_FAIL_WRONG));
    WARD_CHECK(!reopen(&f));
    const ac_id_map *ids = &f.d->current->ids;
    ac_archive_book *book = &ac_archive_books(f.d)[0];
    WARD_CHECK(book->version == 4 && book->used == 2 && ac_book_valid(book, ids, 4));
    static ac_archive_book copy;
#define BAD_BOOK(action)                                                                           \
    do {                                                                                           \
        copy = *book;                                                                              \
        action;                                                                                    \
        WARD_CHECK(!ac_book_valid(&copy, ids, 4));                                                 \
    } while (0)
    BAD_BOOK(copy.version = 0);
    BAD_BOOK(copy.version++);
    BAD_BOOK(copy.used = AC_BOOK_RECEIPTS + 1);
    BAD_BOOK(copy.used = 1);
    BAD_BOOK(copy.entries[0].epoch = 1);
    BAD_BOOK(copy.entries[1].epoch++);
    BAD_BOOK(copy.entries[1].request--);
    BAD_BOOK(copy.entries[1].operation_id--);
    BAD_BOOK(copy.entries[1].operation_id++);
    BAD_BOOK(copy.rows[1].anchor.generation = 0);
    BAD_BOOK(copy.rows[1].anchor.generation++);
    BAD_BOOK(copy.rows[1].image.data[0]++);
    BAD_BOOK(copy.rows[1].anchor.image.data[0]++; copy.rows[1].image.data[0]++);
    BAD_BOOK(copy.entries[0].key.data[26 * 8] = AC_FAIL_WRONG);
    BAD_BOOK(copy.entries[0].key.data[27 * 8] = 8);
    /* Every field is a canonical little endian word. Exercise structural
     * limits independently from the mirrored-file equality check. */
    static const unsigned char bad[][2] = {{0, 0},
                                           {0, 10},
                                           {0, 12},
                                           {1, 110},
                                           {2, AC_EXEC_ADMIN_QUERY},
                                           {3, 1},
                                           {4, 1},
                                           {5, 1},
                                           {6, 1},
                                           {6, 4},
                                           {7, 1},
                                           {7, 4},
                                           {13, 9},
                                           {17, 2},
                                           {18, 2},
                                           {23, 0},
                                           {24, 1},
                                           {25, 3},
                                           {26, AC_FAIL_NEUTRAL},
                                           {26, AC_FAIL_SUCCESS},
                                           {27, 1}};
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i)
        BAD_BOOK(WARD_CHECK(
            !ward_store_le(copy.entries[1].key.data, AC_LEDGER_KEY, 8u * bad[i][0], 8, bad[i][1])));
    BAD_BOOK(copy.entries[1].key.data[15 * 8 + 7] = 1);
    BAD_BOOK(copy.entries[1].key.data[16 * 8 + 7] = 1);
    BAD_BOOK(copy.entries[1].key.data[21 * 8 + 7] = 1);
#undef BAD_BOOK
    /* Keep the receipt intact and vary the independent journal evidence. */
    acct_domain evidence = {0};
#define BAD_BINDING(action)                                                                        \
    do {                                                                                           \
        evidence.tx = f.d->tx;                                                                     \
        memcpy(evidence.ops, f.d->ops, sizeof(evidence.ops));                                      \
        action;                                                                                    \
        WARD_CHECK(!ac_book_bound(book, &evidence, 4, 3));                                         \
    } while (0)
    WARD_CHECK(!ac_book_bound(book, f.d, 4, 2));
    BAD_BINDING(evidence.tx.issued--);
    BAD_BINDING(evidence.tx.last_request--);
    BAD_BINDING(evidence.tx.slots[2].owner.scope = ACCT_ACCOUNTS);
    BAD_BINDING(evidence.tx.slots[2].owner.request++);
    BAD_BINDING(evidence.tx.slots[2].result.id.number++);
    BAD_BINDING(evidence.tx.slots[2].owner.actor++);
    BAD_BINDING(evidence.ops[2].issuer.session++);
    BAD_BINDING(evidence.ops[2].issuer.service++);
    BAD_BINDING(evidence.tx.slots[2].result.epoch++);
    BAD_BINDING(evidence.tx.slots[2].result.outcome = AC_TX_OLD);
    BAD_BINDING(evidence.tx.slots[2].result.outcome = AC_TX_RESERVED);
    BAD_BINDING(evidence.tx.slots[2].result.outcome = AC_TX_RESERVED;
                evidence.tx.log.marker = AC_TX_PUBLISHED);
    BAD_BINDING(evidence.tx.slots[2].result.outcome = AC_TX_RESERVED;
                evidence.tx.log.marker = AC_TX_PUBLISHED; evidence.tx.log.id.number = 3);
#undef BAD_BINDING
    /* Truncating both copies at any byte of the new section is an error.
     * In particular, a complete v1 prefix is never a valid fallback. */
    static unsigned char primary[AC_ARCHIVE_LIMIT], mirror[AC_ARCHIVE_LIMIT];
    static ac_image restored;
    static ac_id_map expected;
    size_t base, size;
    WARD_CHECK(ac_archive_encode(f.d->current, &f.cfg, 4, 3, NULL, primary, &base));
    WARD_CHECK(ac_archive_encode(f.d->current, &f.cfg, 4, 3, book, primary, &size));
    WARD_CHECK(base < size && size <= AC_ARCHIVE_LIMIT);
    memcpy(mirror, primary, size);
    copy.version = 4;
    for (size_t n = base; n < size; ++n)
        WARD_CHECK(
            !ac_archive_decode(&restored, &expected, &f.cfg, 4, 3, &copy, primary, mirror, n));
    WARD_CHECK(ac_archive_decode(&restored, &expected, &f.cfg, 4, 3, &copy, primary, mirror, size));
    for (size_t i = 0; i < 4; ++i) {
        primary[base + 8 * i + 7] ^= 0x80u;
        mirror[base + 8 * i + 7] ^= 0x80u;
        WARD_CHECK(
            !ac_archive_decode(&restored, &expected, &f.cfg, 4, 3, &copy, primary, mirror, size));
        primary[base + 8 * i + 7] ^= 0x80u;
        mirror[base + 8 * i + 7] ^= 0x80u;
    }
    WARD_CHECK(!acct_archive_close(&f.d));
    return 0;
}

static int damaged(int root)
{
    fixture f;
    WARD_CHECK(!start(&f, root));
    WARD_CHECK(!perform(&f, S("a"), 1, 0, 0, AC_FAIL_NEUTRAL));
    WARD_CHECK(!perform(&f, S("a"), 2, 10, 1, AC_FAIL_WRONG));
    WARD_CHECK(!acct_archive_close(&f.d));
    /* Corrupt the same original domain request on both replicas. The
     * independent journal watermark must still veto the pair. */
    int dir = openat(root, "offline-fixture", O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    WARD_CHECK(dir >= 0);
    const char *const paths[] = {".archive-1", ".archive-1.copy"};
    for (size_t i = 0; i < 2; ++i) {
        int fd = openat(dir, paths[i], O_RDWR | O_NOFOLLOW | O_CLOEXEC);
        WARD_CHECK(fd >= 0);
        unsigned char bytes[8];
        off_t at = lseek(fd, -(AC_LEDGER_KEY + 8), SEEK_END);
        WARD_CHECK(at > 0 && pread(fd, bytes, 8, at) == 8 && bytes[0] == 2);
        memset(bytes, 255, sizeof(bytes));
        WARD_CHECK(pwrite(fd, bytes, 8, at) == 8 && !fsync(fd) && !close(fd));
    }
    WARD_CHECK(!close(dir));
    WARD_CHECK(acct_archive_open(&f.cfg, root, NULL, &f.d) == ACCT_RECOVERY && !f.d);
    return 0;
}

int main(void)
{
    if (!geteuid())
        return 77;
    WARD_CHECK(!isolated(basic) && !isolated(authority));
    WARD_CHECK(!isolated(retention) && !isolated(proof) && !isolated(damaged));
    WARD_CHECK(!isolated(settlements) && !isolated(identity));
    WARD_CHECK(!isolated(temporary) && !isolated(persistent) && !isolated(restriction));
    return 0;
}
