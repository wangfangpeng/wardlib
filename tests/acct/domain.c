#include "domain_internal.h"
#include "ward_test.h"

#include <pthread.h>
#include <string.h>

#define S(x) ((ac_span){(x), sizeof(x) - 1})

static const ac_span files[AC_TABLES] = {S("root:x:0:0:::\na:x:1:10:::"),
                                         S("root:!:::::::\na:!:::::::"),
                                         S("root:x:0:\nusers:x:10:a"), S("users:!:a:a\nroot:!::")};

static acct_rc current(void *context, acct_execution *out)
{
    if (!context)
        return ACCT_IO;
    *out = *(acct_execution *)context;
    return ACCT_OK;
}

static acct_execution actor;
static int start(acct_domain **d, uint64_t recipients)
{
    actor = (acct_execution){
        .grant = 1, .session = 2, .service = 3, .now = 10, .expires = 1000, .role = ACCT_ADMIN};
    acct_config cfg = {.key = {9, 8, 7},
                       .current = current,
                       .context = &actor,
                       .retention = 100,
                       .recipients = recipients,
                       .gshadow = 1};
    WARD_CHECK(acct_open(&cfg, files, d) == ACCT_OK);
    return 0;
}

static int read_summary(acct_domain *d, uint64_t epoch, size_t users, size_t groups)
{
    acct_view *v;
    acct_summary summary;
    WARD_CHECK(acct_snapshot(d, NULL, &v) == ACCT_OK);
    WARD_CHECK(acct_status(v, &summary) == ACCT_OK);
    WARD_CHECK(summary.epoch == epoch && summary.accounts == users && summary.group_rows == groups);
    WARD_CHECK(acct_verify(v) == ACCT_DENIED);
    acct_view_drop(&v);
    WARD_CHECK(!v);
    return 0;
}

static int prepare(acct_domain *d, uint64_t req, acct_scope scope, const ac_change *batch,
                   size_t count, acct_id *id, acct_plan **out)
{
    WARD_CHECK(acct_issue_op(d, req, scope, 500, id) == ACCT_OK);
    acct_view *v;
    WARD_CHECK(acct_snapshot(d, id, &v) == ACCT_OK);
    WARD_CHECK(acct_verify(v) == ACCT_OK);
    WARD_CHECK(acct_prepare(d, v, batch, count, out) == ACCT_OK);
    acct_plan *again;
    WARD_CHECK(acct_prepare(d, v, batch, count, &again) == ACCT_CONFLICT && !again);
    acct_view_drop(&v);
    return 0;
}

static int batch_and_notify(void)
{
    acct_domain *d;
    WARD_CHECK(!start(&d, 3));
    acct_view *old;
    WARD_CHECK(acct_snapshot(d, NULL, &old) == ACCT_OK);
    char name[] = "b";
    ac_change ops[] = {{.kind = AC_GROUP_CREATE, .name = S("team"), .id = 20},
                       {.kind = AC_USER_CREATE, .name = S(name), .id = 50, .primary = 20},
                       {.kind = AC_GROUP_MEMBERS, .name = S("team"), .value = S("a,b")}};
    acct_id id;
    acct_plan *p;
    WARD_CHECK(!prepare(d, 1, ACCT_MIXED, ops, 3, &id, &p));
    name[0] = 'c';
    WARD_CHECK(!read_summary(d, 1, 2, 2));
    ac_tx_result result;
    WARD_CHECK(acct_apply(d, &p, &result) == ACCT_OK && !p);
    WARD_CHECK(result.outcome == AC_TX_NEW && result.epoch == 2 && result.pending == 3);
    WARD_CHECK(acct_apply(d, &p, &result) == ACCT_INVALID && !result.epoch);
    WARD_CHECK(acct_lookup(d, id, &result) == ACCT_OK && result.epoch == 2);
    WARD_CHECK(acct_cancel_op(d, id, &result) == ACCT_OK && result.outcome == AC_TX_NEW);
    WARD_CHECK(!read_summary(d, 2, 3, 3));
    acct_view *v;
    WARD_CHECK(acct_snapshot(d, NULL, &v) == ACCT_OK);
    uint32_t uid, primary;
    WARD_CHECK(acct_find(v, S("b"), &uid, &primary) == ACCT_OK && uid == 50 && primary == 20);
    WARD_CHECK(acct_find(old, S("b"), &uid, &primary) == ACCT_NOT_FOUND && !uid && !primary);
    WARD_CHECK(acct_find(v, S("c"), &uid, &primary) == ACCT_NOT_FOUND);
    actor.session++;
    WARD_CHECK(acct_find(v, S("b"), &uid, &primary) == ACCT_DENIED);
    WARD_CHECK(acct_lookup(d, id, &result) == ACCT_UNKNOWN && !result.epoch);
    actor.session--;
    acct_view_drop(&old);
    acct_view_drop(&v);
    acct_event e;
    WARD_CHECK(acct_notify_next(d, &e) == ACCT_DENIED);
    actor.role = ACCT_DELIVER;
    actor.recipient = 4;
    WARD_CHECK(acct_notify_next(d, &e) == ACCT_DENIED);
    actor.recipient = 1;
    WARD_CHECK(acct_notify_next(d, &e) == ACCT_OK && e.epoch == 2 && e.changes == 3 &&
               e.changed_tables == 31 && e.operation == id.number.number);
    WARD_CHECK(acct_notify_next(d, &e) == ACCT_OK && e.operation == id.number.number);
    WARD_CHECK(acct_notify_ack(d, &e) == ACCT_OK);
    WARD_CHECK(acct_notify_ack(d, &e) == ACCT_OK);
    WARD_CHECK(acct_notify_next(d, &e) == ACCT_UNKNOWN && !e.operation);
    actor.recipient = 2;
    WARD_CHECK(acct_notify_next(d, &e) == ACCT_OK);
    ++e.epoch;
    WARD_CHECK(acct_notify_ack(d, &e) == ACCT_UNKNOWN);
    --e.epoch;
    ++e.changes;
    WARD_CHECK(acct_notify_ack(d, &e) == ACCT_UNKNOWN);
    --e.changes;
    ++e.changed_tables;
    WARD_CHECK(acct_notify_ack(d, &e) == ACCT_UNKNOWN);
    --e.changed_tables;
    e.key.ns++;
    WARD_CHECK(acct_notify_ack(d, &e) == ACCT_UNKNOWN);
    e.key.ns--;
    e.recipient = 1;
    WARD_CHECK(acct_notify_ack(d, &e) == ACCT_UNKNOWN);
    e.recipient = 2;
    WARD_CHECK(acct_notify_ack(d, &e) == ACCT_OK);
    actor.recipient = 0;
    actor.role = ACCT_ADMIN;
    WARD_CHECK(acct_lookup(d, id, &result) == ACCT_OK && !result.pending);
    actor.now += 100;
    WARD_CHECK(acct_lookup(d, id, &result) == ACCT_UNKNOWN);
    WARD_CHECK(acct_issue_op(d, 1, ACCT_MIXED, 200, &id) == ACCT_CONFLICT);
    acct_close(&d);
    WARD_CHECK(!d);
    return 0;
}

static int reject_and_cancel(void)
{
    acct_domain *d;
    WARD_CHECK(!start(&d, 0));
    acct_id id;
    acct_plan *plan;
    acct_view *v;
    ac_tx_result result;
    const ac_change ops[] = {
        {.kind = AC_USER_NAME, .name = S("a"), .value = S("b")},
        {.kind = AC_USER_CREATE, .name = S("another"), .id = 1, .primary = 10}};
    WARD_CHECK(acct_issue_op(d, 1, ACCT_ACCOUNTS, 100, &id) == ACCT_OK);
    WARD_CHECK(acct_snapshot(d, &id, &v) == ACCT_OK);
    WARD_CHECK(acct_prepare(d, v, ops, ACCT_BATCH_MAX + 1, &plan) == ACCT_LIMIT && !plan);
    WARD_CHECK(acct_prepare(d, v, ops, 2, &plan) == ACCT_CONFLICT && !plan);
    WARD_CHECK(acct_prepare(d, v, ops, 1, &plan) == ACCT_CONFLICT && !plan);
    acct_view_drop(&v);
    WARD_CHECK(acct_cancel_op(d, id, &result) == ACCT_OK && result.outcome == AC_TX_OLD);
    WARD_CHECK(acct_snapshot(d, &id, &v) == ACCT_CONFLICT && !v);
    WARD_CHECK(!read_summary(d, 1, 2, 2));
    WARD_CHECK(acct_issue_op(d, 2, ACCT_GROUPS, 100, &id) == ACCT_OK);
    WARD_CHECK(acct_snapshot(d, &id, &v) == ACCT_OK);
    WARD_CHECK(acct_prepare(d, v, ops, 1, &plan) == ACCT_DENIED && !plan);
    acct_view_drop(&v);
    WARD_CHECK(!prepare(d, 3, ACCT_ACCOUNTS, ops, 1, &id, &plan));
    actor.real_uid = 12;
    WARD_CHECK(acct_apply(d, &plan, &result) == ACCT_DENIED && !plan && !result.epoch);
    WARD_CHECK(acct_issue_op(d, 4, ACCT_ACCOUNTS, 500, &id) == ACCT_DENIED);
    actor.real_uid = 0;
    WARD_CHECK(!prepare(d, 4, ACCT_ACCOUNTS, ops, 1, &id, &plan));
    actor.service++;
    WARD_CHECK(acct_apply(d, &plan, &result) == ACCT_UNKNOWN && !plan);
    actor.service--;
    WARD_CHECK(!prepare(d, 5, ACCT_ACCOUNTS, ops, 1, &id, &plan));
    WARD_CHECK(acct_cancel_op(d, id, &result) == ACCT_OK);
    WARD_CHECK(acct_apply(d, &plan, &result) == ACCT_CONFLICT && !plan);
    WARD_CHECK(!prepare(d, 6, ACCT_ACCOUNTS, ops, 1, &id, &plan));
    WARD_CHECK(acct_apply(d, &plan, NULL) == ACCT_INVALID && !plan);
    WARD_CHECK(!prepare(d, 7, ACCT_ACCOUNTS, ops, 1, &id, &plan));
    actor.now = 500;
    WARD_CHECK(acct_lookup(d, id, &result) == ACCT_OK && result.outcome == AC_TX_PENDING);
    WARD_CHECK(acct_apply(d, &plan, &result) == ACCT_CONFLICT && !plan);
    id.key.root++;
    WARD_CHECK(acct_cancel_op(d, id, &result) == ACCT_UNKNOWN && !result.epoch);
    id.key.root--;
    WARD_CHECK(acct_cancel_op(d, id, &result) == ACCT_OK && result.outcome == AC_TX_OLD);
    WARD_CHECK(acct_recover(d) == ACCT_OK);
    WARD_CHECK(acct_lookup(d, id, &result) == ACCT_OK && result.outcome == AC_TX_OLD);
    WARD_CHECK(!read_summary(d, 1, 2, 2));
    WARD_CHECK(acct_snapshot(d, NULL, &v) == ACCT_OK);
    uint32_t uid, primary;
    WARD_CHECK(acct_find(v, S("a"), &uid, &primary) == ACCT_OK && uid == 1 && primary == 10);
    WARD_CHECK(acct_prepare(d, v, ops, 1, &plan) == ACCT_DENIED);
    acct_view_drop(&v);
    actor.now = 450;
    WARD_CHECK(acct_recover(d) == ACCT_RECOVERY);
    actor.now = 600;
    actor.role = ACCT_INSPECT;
    WARD_CHECK(!read_summary(d, 1, 2, 2));
    WARD_CHECK(acct_issue_op(d, 8, ACCT_GROUPS, 700, &id) == ACCT_DENIED);
    actor.now = 1000;
    WARD_CHECK(acct_snapshot(d, NULL, &v) == ACCT_DENIED && !v);
    acct_close(&d);
    return 0;
}

typedef struct {
    acct_domain *d;
    acct_plan *plan;
    acct_rc result;
    ac_tx_result receipt;
} writer;
static void *apply_one(void *arg)
{
    writer *w = arg;
    w->result = acct_apply(w->d, &w->plan, &w->receipt);
    return NULL;
}

static int concurrent(void)
{
    acct_domain *d;
    WARD_CHECK(!start(&d, 0));
    writer jobs[AC_TX_SLOTS] = {0};
    pthread_t threads[AC_TX_SLOTS];
    acct_id ids[AC_TX_SLOTS];
    for (size_t i = 0; i < AC_TX_SLOTS; ++i) {
        const ac_change op = {.kind = AC_USER_ID, .name = S("a"), .id = 100 + i};
        jobs[i].d = d;
        WARD_CHECK(!prepare(d, 1 + i, ACCT_ACCOUNTS, &op, 1, &ids[i], &jobs[i].plan));
    }
    acct_id other;
    WARD_CHECK(acct_issue_op(d, 100, ACCT_GROUPS, 600, &other) == ACCT_LIMIT);
    for (size_t i = 0; i < AC_TX_SLOTS; ++i)
        WARD_CHECK(!pthread_create(&threads[i], NULL, apply_one, &jobs[i]));
    size_t winners = 0;
    for (size_t i = 0; i < AC_TX_SLOTS; ++i) {
        WARD_CHECK(!pthread_join(threads[i], NULL));
        WARD_CHECK(!jobs[i].plan);
        if (jobs[i].result == ACCT_OK) {
            WARD_CHECK(jobs[i].receipt.outcome == AC_TX_NEW && jobs[i].receipt.epoch == 2);
            ++winners;
        } else {
            WARD_CHECK(jobs[i].result == ACCT_CONFLICT && !jobs[i].receipt.epoch);
            ac_tx_result result;
            WARD_CHECK(acct_cancel_op(d, ids[i], &result) == ACCT_OK &&
                       result.outcome == AC_TX_OLD);
        }
    }
    WARD_CHECK(winners == 1);
    WARD_CHECK(!read_summary(d, 2, 2, 2));
    acct_close(&d);
    return 0;
}

static int invalid_kinds(void)
{
    acct_domain *d;
    WARD_CHECK(!start(&d, 0));
    for (unsigned i = 1; i <= 3; ++i) {
        acct_id id;
        acct_view *v;
        acct_plan *p;
        ac_change invalid = {.kind = i == 1 ? AC_EDIT_BOUND : AC_CHANGE_NONE};
        WARD_CHECK(!acct_issue_op(d, i, (acct_scope)i, 500, &id));
        WARD_CHECK(!acct_snapshot(d, &id, &v));
        WARD_CHECK(acct_prepare(d, v, &invalid, 1, &p) == ACCT_INVALID && !p);
        acct_view_drop(&v);
    }
    acct_close(&d);
    return 0;
}

static int invalid_open(void)
{
    acct_config c = {
        .key = {1, 2, 3}, .current = current, .context = &actor, .gshadow = 1, .retention = 40};
    acct_domain *d = NULL;
    WARD_CHECK(acct_open(&c, files, NULL) == ACCT_INVALID);
    WARD_CHECK(acct_open(NULL, files, &d) == ACCT_INVALID && !d);
    WARD_CHECK(acct_open(&c, NULL, &d) == ACCT_INVALID && !d);
    c.current = NULL;
    WARD_CHECK(acct_open(&c, files, &d) == ACCT_INVALID && !d);
    c.current = current;
    c.retention = 0;
    WARD_CHECK(acct_open(&c, files, &d) == ACCT_INVALID && !d);
    c.retention = 40;
    c.key.root = 0;
    WARD_CHECK(acct_open(&c, files, &d) == ACCT_INVALID && !d);
    c.key.root = 1;
    ac_span bad[AC_TABLES];
    memcpy(bad, files, sizeof(bad));
    bad[0] = S("bad");
    WARD_CHECK(acct_open(&c, bad, &d) == ACCT_FORMAT && !d);
    bad[0].size = AC_TABLE_BYTES + 1;
    WARD_CHECK(acct_open(&c, bad, &d) == ACCT_LIMIT && !d);
    acct_close(&d);
    acct_close(NULL);
    return 0;
}

static int authorization(void)
{
    acct_domain *d;
    WARD_CHECK(!start(&d, 3));
    acct_view *v;
    acct_summary summary;
    acct_execution good = actor;
    WARD_CHECK(acct_snapshot(NULL, NULL, &v) == ACCT_INVALID && !v);
    WARD_CHECK(acct_snapshot(d, NULL, NULL) == ACCT_INVALID);
    WARD_CHECK(acct_verify(NULL) == ACCT_INVALID);
    WARD_CHECK(acct_admin_check(NULL) == ACCT_INVALID);
    WARD_CHECK(acct_status(NULL, NULL) == ACCT_INVALID);
    WARD_CHECK(acct_recover(NULL) == ACCT_INVALID);
    acct_view_drop(NULL);
    acct_plan_drop(NULL);
    for (int i = 0; i < 9; ++i) {
        actor = good;
        switch (i) {
        case 0:
            actor.grant = 0;
            break;
        case 1:
            actor.service = 0;
            break;
        case 2:
            actor.session = 0;
            break;
        case 3:
            actor.expires = actor.now;
            break;
        case 4:
            actor.real_uid = UINT32_MAX;
            break;
        case 5:
            actor.effective_uid = UINT32_MAX;
            break;
        case 6:
            actor.real_gid = UINT32_MAX;
            break;
        case 7:
            actor.effective_gid = UINT32_MAX;
            break;
        default:
            actor.effective_uid = 9;
            break;
        }
        WARD_CHECK(acct_snapshot(d, NULL, &v) == ACCT_DENIED && !v);
    }
    actor = good;
    actor.role = ACCT_INSPECT;
    WARD_CHECK(!acct_snapshot(d, NULL, &v));
    WARD_CHECK(acct_admin_check(v) == ACCT_DENIED);
    uint32_t a, b;
    int64_t age[6];
    WARD_CHECK(acct_age_summary(v, S("a"), NULL) == ACCT_INVALID);
    WARD_CHECK(acct_age_summary(v, S("a"), age) == ACCT_DENIED);
    WARD_CHECK(acct_find(v, S("a"), NULL, &b) == ACCT_INVALID);
    WARD_CHECK(acct_find(v, S("a"), &a, NULL) == ACCT_INVALID);
    WARD_CHECK(acct_find(v, S("a"), &a, &a) == ACCT_INVALID);
    WARD_CHECK(acct_find(v, S("a:b"), &a, &b) == ACCT_INVALID);
    char long_name[AC_ID_NAME_MAX + 1] = {0};
    WARD_CHECK(acct_find(v, (ac_span){long_name, sizeof(long_name)}, &a, &b) == ACCT_INVALID);
    for (int i = 0; i < 7; ++i) {
        actor = good;
        actor.role = ACCT_INSPECT;
        switch (i) {
        case 0:
            ++actor.grant;
            break;
        case 1:
            ++actor.real_uid;
            break;
        case 2:
            ++actor.effective_uid;
            break;
        case 3:
            ++actor.real_gid;
            break;
        case 4:
            ++actor.effective_gid;
            break;
        case 5:
            ++actor.expires;
            break;
        default:
            actor.role = ACCT_ADMIN;
            break;
        }
        WARD_CHECK(acct_status(v, &summary) == ACCT_DENIED && !summary.epoch);
    }
    acct_view_drop(&v);
    actor = good;
    actor.role = ACCT_DELIVER;
    acct_event e;
    WARD_CHECK(acct_notify_next(d, NULL) == ACCT_INVALID);
    WARD_CHECK(acct_notify_ack(d, NULL) == ACCT_INVALID);
    WARD_CHECK(acct_notify_next(d, &e) == ACCT_DENIED);
    actor.recipient = 3;
    WARD_CHECK(acct_notify_next(d, &e) == ACCT_DENIED);
    actor.recipient = 1;
    WARD_CHECK(acct_notify_ack(d, &e) == ACCT_UNKNOWN);
    actor = good;
    WARD_CHECK(acct_notify_ack(d, &e) == ACCT_DENIED);
    WARD_CHECK(acct_snapshot(d, NULL, &v) == ACCT_OK);
    actor.now--;
    WARD_CHECK(acct_verify(v) == ACCT_RECOVERY);
    acct_view_drop(&v);
    acct_close(&d);
    return 0;
}

static int handles(void)
{
    acct_domain *d, *other;
    WARD_CHECK(!start(&d, 0));
    WARD_CHECK(!start(&other, 0));
    acct_id id;
    WARD_CHECK(acct_issue_op(d, 1, ACCT_ACCOUNTS, 50, NULL) == ACCT_INVALID);
    WARD_CHECK(acct_issue_op(d, 0, ACCT_ACCOUNTS, 50, &id) == ACCT_INVALID);
    WARD_CHECK(acct_issue_op(d, 1, ACCT_SCOPE_NONE, 50, &id) == ACCT_INVALID);
    WARD_CHECK(acct_issue_op(d, 1, ACCT_SCOPE_END, 50, &id) == ACCT_INVALID);
    WARD_CHECK(acct_issue_op(d, 1, ACCT_ACCOUNTS, actor.now, &id) == ACCT_DENIED);
    WARD_CHECK(acct_issue_op(d, 1, ACCT_ACCOUNTS, actor.expires + 1, &id) == ACCT_DENIED);
    WARD_CHECK(!acct_issue_op(d, 1, ACCT_ACCOUNTS, 50, &id));
    acct_view *v;
    acct_id bad = id;
    ac_tx_result r;
    WARD_CHECK(acct_lookup(d, id, NULL) == ACCT_INVALID);
    bad.number.number = 0;
    WARD_CHECK(acct_lookup(d, bad, &r) == ACCT_UNKNOWN);
    bad.number.number = 999;
    WARD_CHECK(acct_snapshot(d, &bad, &v) == ACCT_UNKNOWN && !v);
    bad = id;
    ++bad.key.ns;
    WARD_CHECK(acct_snapshot(d, &bad, &v) == ACCT_UNKNOWN && !v);
    WARD_CHECK(!acct_snapshot(d, &id, &v));
    ac_change c = {.kind = AC_USER_NAME, .name = S("a"), .value = S("b")};
    acct_plan *plan;
    WARD_CHECK(acct_prepare(d, v, &c, 1, NULL) == ACCT_INVALID);
    WARD_CHECK(acct_prepare(d, v, NULL, 1, &plan) == ACCT_INVALID && !plan);
    WARD_CHECK(acct_prepare(NULL, v, &c, 1, &plan) == ACCT_INVALID && !plan);
    WARD_CHECK(acct_prepare(d, NULL, &c, 1, &plan) == ACCT_INVALID && !plan);
    WARD_CHECK(acct_prepare(other, v, &c, 1, &plan) == ACCT_INVALID && !plan);
    WARD_CHECK(acct_prepare(d, v, &c, 0, &plan) == ACCT_INVALID && !plan);
    WARD_CHECK(acct_prepare(d, v, &c, ACCT_BATCH_MAX + 1, &plan) == ACCT_LIMIT && !plan);
    actor.effective_uid = 1;
    WARD_CHECK(acct_prepare(d, v, &c, 1, &plan) == ACCT_DENIED && !plan);
    actor.effective_uid = 0;
    WARD_CHECK(!acct_prepare(d, v, &c, 1, &plan));
    WARD_CHECK(acct_apply(other, &plan, &r) == ACCT_INVALID && !plan);
    WARD_CHECK(acct_apply(d, NULL, &r) == ACCT_INVALID);
    WARD_CHECK(acct_migration_check(v, id.key) == ACCT_INVALID);
    acct_view_drop(&v);
    WARD_CHECK(acct_migration_check(NULL, id.key) == ACCT_INVALID);
    actor.now = 50;
    WARD_CHECK(!acct_recover(d));
    WARD_CHECK(!acct_lookup(d, id, &r) && r.outcome == AC_TX_OLD);
    acct_close(&d);
    acct_close(&other);
    return 0;
}

static int write_lifetime(void)
{
    acct_domain *d;
    WARD_CHECK(!start(&d, 0));
    acct_view *v = NULL, *other = NULL;
    acct_plan *p = NULL, *bad = NULL;
    acct_id first, second;
    ac_tx_result result;
    acct_audit_record audit;
    ac_scratch index;
    WARD_CHECK(!acct_snapshot(d, NULL, &v));
    WARD_CHECK(acct_write_index(v, 1, &index) == ACCT_DENIED);
    WARD_CHECK(acct_prepare_sort(d, v, &p) == ACCT_DENIED && !p);
    acct_view_drop(&v);
    WARD_CHECK(!acct_issue_op(d, 1, ACCT_GROUPS, 80, &first));
    WARD_CHECK(!acct_snapshot(d, &first, &v));
    WARD_CHECK(!acct_issue_op(d, 2, ACCT_ACCOUNTS, 80, &second));
    WARD_CHECK(!acct_snapshot(d, &second, &other));
    WARD_CHECK(acct_write_index(v, 1, NULL) == ACCT_INVALID);
    WARD_CHECK(acct_write_index(NULL, 1, &index) == ACCT_DENIED);
    WARD_CHECK(acct_write_index(v, 0, &index) == ACCT_DENIED);
    WARD_CHECK(!acct_write_index(v, 1, &index) && index.used[AC_GROUP] == 2);
    actor.effective_gid = 1;
    WARD_CHECK(acct_write_index(v, 1, &index) != ACCT_OK && !index.used[AC_GROUP]);
    actor.effective_gid = 0;
    WARD_CHECK(acct_prepare_sort(d, v, NULL) == ACCT_INVALID);
    WARD_CHECK(acct_prepare_sort(d, NULL, &p) == ACCT_DENIED && !p);
    WARD_CHECK(!acct_prepare_sort(d, v, &p));
    WARD_CHECK(acct_prepare_sort(d, v, &bad) == ACCT_CONFLICT && !bad);
    WARD_CHECK(acct_write_index(v, 1, &index) == ACCT_CONFLICT);
    WARD_CHECK(!acct_apply(d, &p, &result) && result.outcome == AC_TX_NEW);
    WARD_CHECK(acct_write_index(other, 1, &index) == ACCT_CONFLICT);
    WARD_CHECK(acct_prepare_sort(d, other, &bad) == ACCT_CONFLICT && !bad);
    int64_t days[6];
    WARD_CHECK(acct_age_summary(other, S("a"), days) == ACCT_CONFLICT && !days[0]);
    WARD_CHECK(acct_write_index(v, 1, &index) == ACCT_CONFLICT);
    WARD_CHECK(acct_audit_lookup(d, first, NULL) == ACCT_INVALID);
    WARD_CHECK(!acct_audit_lookup(d, first, &audit) && audit.kind == ACCT_AUDIT_EDIT);
    actor.role = ACCT_INSPECT;
    WARD_CHECK(acct_audit_lookup(d, first, &audit) == ACCT_DENIED && !audit.kind);
    WARD_CHECK(acct_write_index(other, 1, &index) == ACCT_DENIED);
    actor.role = ACCT_ADMIN;
    WARD_CHECK(!acct_cancel_op(d, second, &result));
    acct_view_drop(&v);
    acct_view_drop(&other);
    acct_close(&d);
    return 0;
}

/* The private edit receipt distinguishes an unchanged group from cancellation.
 * The ordinary receipt must agree without revealing that extra detail. */
static int edit_receipt(acct_domain *d, acct_id id, acct_rc status, ac_tx_outcome outcome,
                        int expected)
{
    ac_tx_result edit = {{3, 4}, AC_TX_NEW, 5, 6}, ordinary;
    int unchanged = -1;
    WARD_CHECK(acct_lookup_edit(d, id, &edit, &unchanged) == status);
    WARD_CHECK(unchanged == expected && edit.outcome == outcome);
    WARD_CHECK(acct_lookup(d, id, &ordinary) == status);
    WARD_CHECK(ordinary.id.domain == edit.id.domain && ordinary.id.number == edit.id.number &&
               ordinary.epoch == edit.epoch && ordinary.pending == edit.pending &&
               ordinary.outcome == edit.outcome);
    if (status == ACCT_OK)
        WARD_CHECK(edit.id.domain == id.number.domain && edit.id.number == id.number.number);
    else
        WARD_CHECK(!edit.id.domain && !edit.id.number && !edit.epoch && !edit.pending);
    return 0;
}

static int reject_unchanged(const acct_view *v, uint64_t grant, ac_span name, uint32_t gid)
{
    ac_tx_result r = {{3, 4}, AC_TX_NEW, 5, 6};
    WARD_CHECK(acct_group_unchanged(v, grant, name, gid, &r) != ACCT_OK);
    WARD_CHECK(!r.id.domain && !r.id.number && !r.outcome && !r.epoch && !r.pending);
    return 0;
}

static int unchanged_scope(void)
{
    acct_domain *d;
    WARD_CHECK(!start(&d, 1));
    acct_view *v;
    acct_id id;
    ac_tx_result r;
    WARD_CHECK(!acct_snapshot(d, NULL, &v));
    WARD_CHECK(!reject_unchanged(NULL, 1, S("users"), 10));
    WARD_CHECK(!reject_unchanged(v, 1, S("users"), 10));
    acct_view_drop(&v);
    const acct_scope bad[] = {ACCT_ACCOUNTS, ACCT_MIXED};
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i) {
        WARD_CHECK(!acct_issue_op(d, i + 1, bad[i], 40, &id) && !acct_snapshot(d, &id, &v));
        WARD_CHECK(!reject_unchanged(v, 1, S("users"), 10));
        WARD_CHECK(!acct_cancel_op(d, id, &r) && r.outcome == AC_TX_OLD);
        WARD_CHECK(!edit_receipt(d, id, ACCT_OK, AC_TX_OLD, 0));
        acct_view_drop(&v);
    }
    WARD_CHECK(!acct_issue_op(d, 3, ACCT_GROUPS, 40, &id) && !acct_snapshot(d, &id, &v));
    WARD_CHECK(acct_group_unchanged(v, 1, S("users"), 10, NULL) == ACCT_INVALID);
    WARD_CHECK(!reject_unchanged(v, 0, S("users"), 10));
    WARD_CHECK(!reject_unchanged(v, 2, S("users"), 10));
    WARD_CHECK(!reject_unchanged(v, 1, S("root"), 0));
    WARD_CHECK(!reject_unchanged(v, 1, S("root"), 10));
    WARD_CHECK(!reject_unchanged(v, 1, S("users"), UINT32_MAX));
    WARD_CHECK(!reject_unchanged(v, 1, S("users"), 11));
    WARD_CHECK(!reject_unchanged(v, 1, S("user"), 10));
    WARD_CHECK(!reject_unchanged(v, 1, S("users\0extra"), 10));
    WARD_CHECK(!reject_unchanged(v, 1, (ac_span){0}, 10));
    WARD_CHECK(!reject_unchanged(v, 1, S(""), 10));
    char long_name[AC_ID_NAME_MAX + 1] = {0};
    WARD_CHECK(!reject_unchanged(v, 1, (ac_span){long_name, sizeof(long_name)}, 10));
    ++actor.session;
    WARD_CHECK(!reject_unchanged(v, 1, S("users"), 10));
    --actor.session;
    actor.role = ACCT_INSPECT;
    WARD_CHECK(!reject_unchanged(v, 1, S("users"), 10));
    actor.role = ACCT_ADMIN;
    WARD_CHECK(!edit_receipt(d, id, ACCT_OK, AC_TX_RESERVED, 0));
    actor.now = 40;
    WARD_CHECK(!reject_unchanged(v, 1, S("users"), 10));
    WARD_CHECK(!edit_receipt(d, id, ACCT_OK, AC_TX_PENDING, 0));
    WARD_CHECK(!acct_recover(d) && !edit_receipt(d, id, ACCT_OK, AC_TX_OLD, 0));
    WARD_CHECK(!read_summary(d, 1, 2, 2));
    acct_view_drop(&v);
    acct_close(&d);

    /* Split rows are accepted on import but do not identify a unique row. */
    const ac_span split[] = {files[0], files[1], S("root:x:0:\nusers:x:10:a\nusers:x:10:"),
                             files[3]};
    const acct_config cfg = {.key = {4, 5, 6},
                             .current = current,
                             .context = &actor,
                             .retention = 100,
                             .gshadow = 1,
                             .split = 1};
    WARD_CHECK(!acct_open(&cfg, split, &d));
    WARD_CHECK(!acct_issue_op(d, 1, ACCT_GROUPS, 80, &id) && !acct_snapshot(d, &id, &v));
    WARD_CHECK(!reject_unchanged(v, 1, S("users"), 10));
    WARD_CHECK(!acct_cancel_op(d, id, &r) && !edit_receipt(d, id, ACCT_OK, AC_TX_OLD, 0));
    acct_view_drop(&v);
    acct_close(&d);
    return 0;
}

/* Change the monitor response only after the initial index check. */
typedef struct {
    unsigned calls;
    acct_execution live;
} second_sample;

static acct_rc resample(void *context, acct_execution *out)
{
    second_sample *sample = context;
    *out = ++sample->calls == 2 ? sample->live : actor;
    return ACCT_OK;
}

static int unchanged_recheck(void)
{
    actor = (acct_execution){
        .grant = 1, .session = 2, .service = 3, .now = 10, .expires = 1000, .role = ACCT_ADMIN};
    second_sample sample = {.live = actor};
    const acct_config cfg = {
        .key = {5, 6, 7}, .current = resample, .context = &sample, .retention = 100, .gshadow = 1};
    acct_domain *d;
    acct_id id;
    acct_view *v;
    WARD_CHECK(!acct_open(&cfg, files, &d));
    WARD_CHECK(!acct_issue_op(d, 1, ACCT_GROUPS, 40, &id) && !acct_snapshot(d, &id, &v));
    sample.calls = 0;
    ++sample.live.session;
    WARD_CHECK(!reject_unchanged(v, 1, S("users"), 10) && sample.calls == 2);
    WARD_CHECK(!edit_receipt(d, id, ACCT_OK, AC_TX_RESERVED, 0));
    sample.calls = 0;
    sample.live = actor;
    sample.live.role = ACCT_INSPECT;
    WARD_CHECK(!reject_unchanged(v, 1, S("users"), 10) && sample.calls == 2);
    sample.calls = 0;
    sample.live = actor;
    sample.live.now = 40;
    WARD_CHECK(!reject_unchanged(v, 1, S("users"), 10) && sample.calls == 2);
    actor.now = 40;
    WARD_CHECK(!acct_recover(d) && !edit_receipt(d, id, ACCT_OK, AC_TX_OLD, 0));
    acct_view_drop(&v);
    acct_close(&d);
    return 0;
}

static int unchanged_epoch(void)
{
    acct_domain *d;
    WARD_CHECK(!start(&d, 1));
    acct_view *older, *active;
    acct_id a, b;
    WARD_CHECK(!acct_issue_op(d, 1, ACCT_GROUPS, 40, &a) && !acct_snapshot(d, &a, &older));
    WARD_CHECK(!acct_issue_op(d, 2, ACCT_GROUPS, 40, &b) && !acct_snapshot(d, &b, &active));
    const ac_change op = {.kind = AC_GROUP_CREATE, .name = S("team"), .id = 20};
    acct_plan *plan;
    ac_tx_result r;
    WARD_CHECK(!acct_prepare(d, active, &op, 1, &plan));
    WARD_CHECK(!reject_unchanged(active, 1, S("users"), 10));
    WARD_CHECK(!acct_apply(d, &plan, &r) && r.outcome == AC_TX_NEW && r.pending == 1);
    WARD_CHECK(!edit_receipt(d, b, ACCT_OK, AC_TX_NEW, 0));
    /* The exact name and gid still match, but this epoch cannot be used. */
    WARD_CHECK(!reject_unchanged(older, 1, S("users"), 10));
    int confirmed = 1;
    WARD_CHECK(!acct_cancel_group_edit(older, 0, &r, &confirmed) && !confirmed);
    WARD_CHECK(!edit_receipt(d, a, ACCT_OK, AC_TX_OLD, 0));
    WARD_CHECK(!read_summary(d, 2, 2, 3));
    acct_view_drop(&active);
    acct_view_drop(&older);
    acct_close(&d);
    return 0;
}

typedef struct {
    acct_view *view;
    acct_rc status;
    ac_tx_result receipt;
} group_job;

static void *same_group(void *context)
{
    group_job *job = context;
    job->status = acct_group_unchanged(job->view, 1, S("users"), 10, &job->receipt);
    return NULL;
}

static int unchanged_replay(void)
{
    acct_domain *d;
    acct_id id;
    WARD_CHECK(!start(&d, 1) && !acct_issue_op(d, 1, ACCT_GROUPS, 50, &id));
    group_job jobs[2] = {0};
    pthread_t threads[2];
    for (size_t i = 0; i < 2; ++i)
        WARD_CHECK(!acct_snapshot(d, &id, &jobs[i].view));
    for (size_t i = 0; i < 2; ++i)
        WARD_CHECK(!pthread_create(&threads[i], NULL, same_group, &jobs[i]));
    int successes = 0;
    for (size_t i = 0; i < 2; ++i) {
        WARD_CHECK(!pthread_join(threads[i], NULL));
        const ac_tx_result *r = &jobs[i].receipt;
        if (jobs[i].status == ACCT_OK) {
            ++successes;
            WARD_CHECK(r->outcome == AC_TX_OLD && r->epoch == 1 && !r->pending &&
                       r->id.domain == id.number.domain && r->id.number == id.number.number);
        } else {
            WARD_CHECK(jobs[i].status == ACCT_CONFLICT && !r->outcome && !r->epoch);
        }
    }
    WARD_CHECK(successes == 1 && !edit_receipt(d, id, ACCT_OK, AC_TX_OLD, 1));
    acct_view *more;
    WARD_CHECK(acct_snapshot(d, &id, &more) == ACCT_CONFLICT && !more);
    WARD_CHECK(!reject_unchanged(jobs[0].view, 1, S("users"), 10));
    ac_tx_result r;
    WARD_CHECK(!acct_cancel_op(d, id, &r) && r.outcome == AC_TX_OLD);
    WARD_CHECK(!edit_receipt(d, id, ACCT_OK, AC_TX_OLD, 1));
    acct_audit_record audit;
    WARD_CHECK(acct_audit_lookup(d, id, &audit) == ACCT_NOT_FOUND && !audit.operation);
    actor.role = ACCT_DELIVER;
    actor.recipient = 1;
    acct_event event;
    WARD_CHECK(acct_notify_next(d, &event) == ACCT_UNKNOWN && !event.operation);
    actor.recipient = 0;
    actor.role = ACCT_ADMIN;
    WARD_CHECK(!read_summary(d, 1, 2, 2));

    int flag = 1;
    WARD_CHECK(acct_lookup_edit(d, id, NULL, &flag) == ACCT_INVALID && !flag);
    WARD_CHECK(acct_lookup_edit(d, id, &r, NULL) == ACCT_INVALID && !r.outcome);
    WARD_CHECK(!edit_receipt(NULL, id, ACCT_INVALID, AC_TX_EMPTY, 0));
    acct_id bad = id;
    ++bad.request;
    WARD_CHECK(!edit_receipt(d, bad, ACCT_UNKNOWN, AC_TX_EMPTY, 0));
    bad = id;
    bad.scope = ACCT_ACCOUNTS;
    WARD_CHECK(!edit_receipt(d, bad, ACCT_UNKNOWN, AC_TX_EMPTY, 0));
    bad = id;
    ++bad.key.root;
    WARD_CHECK(!edit_receipt(d, bad, ACCT_UNKNOWN, AC_TX_EMPTY, 0));
    ++actor.grant;
    WARD_CHECK(!edit_receipt(d, id, ACCT_UNKNOWN, AC_TX_EMPTY, 0));
    --actor.grant;
    ++actor.session;
    WARD_CHECK(!edit_receipt(d, id, ACCT_UNKNOWN, AC_TX_EMPTY, 0));
    --actor.session;
    actor.role = ACCT_INSPECT;
    WARD_CHECK(!edit_receipt(d, id, ACCT_DENIED, AC_TX_EMPTY, 0));
    actor.role = ACCT_ADMIN;

    /* Keep every other slot reserved. At expiry only this slot can be reused. */
    acct_id next;
    for (uint64_t request = 2; request <= AC_TX_SLOTS; ++request)
        WARD_CHECK(!acct_issue_op(d, request, ACCT_GROUPS, 500, &next));
    actor.now = 109;
    WARD_CHECK(!edit_receipt(d, id, ACCT_OK, AC_TX_OLD, 1));
    WARD_CHECK(acct_issue_op(d, AC_TX_SLOTS + 1, ACCT_GROUPS, 500, &next) == ACCT_LIMIT);
    actor.now = 110;
    WARD_CHECK(!edit_receipt(d, id, ACCT_UNKNOWN, AC_TX_EMPTY, 0));
    WARD_CHECK(!acct_issue_op(d, AC_TX_SLOTS + 1, ACCT_GROUPS, 500, &next));
    WARD_CHECK(!reject_unchanged(jobs[1].view, 1, S("users"), 10));
    WARD_CHECK(!edit_receipt(d, next, ACCT_OK, AC_TX_RESERVED, 0));
    WARD_CHECK(!acct_cancel_op(d, next, &r) && !edit_receipt(d, next, ACCT_OK, AC_TX_OLD, 0));
    WARD_CHECK(!edit_receipt(d, id, ACCT_UNKNOWN, AC_TX_EMPTY, 0));
    WARD_CHECK(!read_summary(d, 1, 2, 2));
    for (size_t i = 0; i < 2; ++i)
        acct_view_drop(&jobs[i].view);
    acct_close(&d);
    return 0;
}

static acct_rc ready(void *ctx, const ac_image *image, const acct_execution *who, const acct_id *id,
                     ac_image *candidate)
{
    (void)ctx;
    (void)image;
    (void)who;
    (void)id;
    (void)candidate;
    return ACCT_OK;
}

static acct_rc outside(void *ctx, const ac_image *image, const acct_execution *who,
                       const acct_id *id, ac_image *candidate)
{
    (void)image;
    (void)who;
    (void)id;
    int mode = *(int *)ctx;
    ac_id_snapshot target;
    if (ac_id_read(&candidate->ids, S("a"), &target) ||
        ac_id_apply(&candidate->ids, &target, (ac_id_edit){.op = AC_CREDENTIAL}))
        return ACCT_IO;
    /* All changes except the scope violation are individually parseable. */
    switch (mode) {
    case 1:
        candidate->tables[AC_PASSWD].bytes[5] = 'y';
        break;
    case 2:
        candidate->tables[AC_GROUP].bytes[5] = 'y';
        break;
    case 3:
        candidate->tables[AC_GSHADOW].bytes[6] = '*';
        break;
    case 4:
        candidate->split = 1;
        break;
    case 5:
        candidate->gshadow = 0;
        candidate->tables[AC_GSHADOW].length = 0;
        break;
    case 6:
        candidate->tables[AC_SHADOW].bytes[5] = '*';
        break;
    default:
        return ACCT_IO;
    }
    return ACCT_OK;
}

static int limits_and_projection(void)
{
    acct_domain *d;
    for (int mode = 0; mode <= 8; ++mode) {
        WARD_CHECK(!start(&d, 0));
        acct_view *v = NULL, *again = NULL;
        acct_id id;
        WARD_CHECK(!acct_issue_op(d, 1, ACCT_ACCOUNTS, 80, &id));
        WARD_CHECK(!acct_snapshot(d, &id, &v));
        ac_span targets[] = {S("a"), S("a")};
        if (mode == 7)
            targets[0] = S("unknown");
        if (mode == 8)
            targets[0] = S("bad:");
        ac_tx_result result;
        acct_rc expected = mode == 7 ? ACCT_NOT_FOUND : mode == 8 ? ACCT_INVALID : ACCT_CONFLICT;
        WARD_CHECK(acct_protected_update(d, v, targets, mode == 0 ? 2 : 1, &mode, ready, outside,
                                         &result) == expected);
        WARD_CHECK(!result.epoch && acct_snapshot(d, &id, &again) == ACCT_CONFLICT && !again);
        WARD_CHECK(!acct_cancel_op(d, id, &result) && result.outcome == AC_TX_OLD);
        WARD_CHECK(!read_summary(d, 1, 2, 2));
        acct_view_drop(&v);
        acct_close(&d);
    }
    ac_span tables[AC_TABLES] = {files[0], S("root:!:::::::\na:!:1::::::18446744073709551615"),
                                 files[2], files[3]};
    acct_config cfg = {
        .key = {9, 8, 7}, .current = current, .context = &actor, .retention = 100, .gshadow = 1};
    WARD_CHECK(!acct_open(&cfg, tables, &d));
    acct_view *v = NULL;
    int64_t days[6];
    WARD_CHECK(!acct_snapshot(d, NULL, &v));
    WARD_CHECK(!acct_age_summary(v, S("a"), days) && days[0] == 1 && days[5] == -1);
    acct_view_drop(&v);
    acct_close(&d);
    tables[AC_SHADOW] = S("root:!:::::::\na:!:18446744073709551615::::::");
    WARD_CHECK(acct_open(&cfg, tables, &d) == ACCT_FORMAT && !d);
    tables[AC_SHADOW] = S("root:!:::::::\na:!::::::9223372036854775808:");
    WARD_CHECK(acct_open(&cfg, tables, &d) == ACCT_FORMAT && !d);
    return 0;
}

static int group_error_receipts(void)
{
    acct_domain *d;
    acct_view *v;
    acct_id id;
    int confirmed = 1;
    ac_tx_result result;
    WARD_CHECK(!start(&d, 0));
    WARD_CHECK(acct_cancel_group_edit(NULL, 0, &result, &confirmed) == ACCT_INVALID && !confirmed);
    WARD_CHECK(!acct_issue_op(d, 1, ACCT_GROUPS, 40, &id) && !acct_snapshot(d, &id, &v));
    WARD_CHECK(acct_cancel_group_edit(v, 0, &result, NULL) == ACCT_INVALID);
    WARD_CHECK(acct_cancel_group_edit(v, 0, NULL, &confirmed) == ACCT_INVALID && !confirmed);
    WARD_CHECK(acct_cancel_group_edit(v, 2, &result, &confirmed) == ACCT_INVALID && !confirmed);
    /* No preparation occurred, so the requested phase cannot be attested. */
    WARD_CHECK(!acct_cancel_group_edit(v, 1, &result, &confirmed) && !confirmed);
    WARD_CHECK(result.outcome == AC_TX_OLD);
    WARD_CHECK(!acct_cancel_group_edit(v, 0, &result, &confirmed) && !confirmed);
    acct_view_drop(&v);
    WARD_CHECK(!acct_issue_op(d, 2, ACCT_GROUPS, 40, &id) && !acct_snapshot(d, &id, &v));
    ac_change drop = {.kind = AC_GROUP_DROP, .name = S("users")};
    acct_plan *plan;
    ac_group_error error;
    WARD_CHECK(acct_prepare_detail(d, v, &drop, 1, &plan, &error) == ACCT_CONFLICT && !plan &&
               error == AC_GERR_PRIMARY);
    ++actor.grant;
    WARD_CHECK(acct_cancel_group_edit(v, 1, &result, &confirmed) == ACCT_UNKNOWN && !confirmed);
    --actor.grant;
    WARD_CHECK(!acct_cancel_group_edit(v, 1, &result, &confirmed) && confirmed);
    WARD_CHECK(!acct_cancel_group_edit(v, 1, &result, &confirmed) && !confirmed);
    acct_view_drop(&v);
    WARD_CHECK(!acct_issue_op(d, 3, ACCT_MIXED, 40, &id) && !acct_snapshot(d, &id, &v));
    error = AC_GERR_PRIMARY;
    WARD_CHECK(acct_prepare_detail(d, v, &drop, 1, &plan, &error) == ACCT_CONFLICT && !plan &&
               !error);
    WARD_CHECK(acct_cancel_group_edit(v, 1, &result, &confirmed) == ACCT_INVALID && !confirmed);
    WARD_CHECK(!acct_cancel_op(d, id, &result));
    acct_view_drop(&v);
    WARD_CHECK(!acct_issue_op(d, 4, ACCT_GROUPS, 40, &id) && !acct_snapshot(d, &id, &v));
    actor.now = 41;
    WARD_CHECK(!acct_cancel_group_edit(v, 0, &result, &confirmed) && !confirmed);
    acct_view_drop(&v);
    acct_close(&d);
    return 0;
}

int main(void)
{
    WARD_CHECK(!group_error_receipts());
    WARD_CHECK(!unchanged_scope());
    WARD_CHECK(!unchanged_recheck());
    WARD_CHECK(!unchanged_epoch());
    WARD_CHECK(!unchanged_replay());
    WARD_CHECK(!limits_and_projection());
    WARD_CHECK(!write_lifetime());
    WARD_CHECK(!invalid_open());
    WARD_CHECK(!authorization());
    WARD_CHECK(!handles());
    WARD_CHECK(!invalid_kinds());
    WARD_CHECK(!batch_and_notify());
    WARD_CHECK(!reject_and_cancel());
    WARD_CHECK(!concurrent());
    return 0;
}
