#include "archive_batch_fixture.h"

/* Fail after a chosen trusted observation. These faults affect only the
 * test's disposable monitor, not the resolver in restart tests. */
enum { REVOKED = 8, EXPIRED, EARLY_ROW, LATE_SAMPLE, FINAL_ROLLBACK, FORGOT_GRANT, EMPTY_CONFIG };

static acct_rc sample(void *ctx, const acct_execution *who, const acct_id *id,
                      const ac_id_snapshot *target, ac_credential_source *src)
{
    fixture *f = ctx;
    acct_rc rc = resolve(ctx, who, id, target, src);
    if (rc)
        return rc;
    if (f->change == FORGOT_GRANT)
        src->view.grant = NULL;
    if (f->change == EMPTY_CONFIG)
        src->view.service_count = 0;
    if (f->visits == 2) {
        if (f->change == REVOKED)
            f->who.session++;
        if (f->change == EXPIRED)
            f->who.now = 900;
        if (f->change == FINAL_ROLLBACK)
            ++src->failure_time.mono;
    }
    if (f->change == EARLY_ROW || f->change == LATE_SAMPLE) {
        if (target->target.uid == 1)
            f->grant.expires = who->now + 1;
        if (f->visits == 4) {
            ++f->who.now;
            if (f->change == LATE_SAMPLE)
                ++src->failure_time.mono;
        }
    }
    return ACCT_OK;
}

static int batch(fixture *f, size_t count, acct_rc expected)
{
    f->calls = f->visits = 0;
    ++f->who.now;
    acct_id id;
    WARD_CHECK(!acct_issue_op(f->d, ++f->next, ACCT_ACCOUNTS, 900, &id));
    acct_view *view = NULL;
    WARD_CHECK(!acct_snapshot(f->d, &id, &view));
    const ac_batch_monitor monitor = {f, sample};
    const ac_batch_item items[] = {{S("a"), S("H*2vuXp#5Lb")}, {S("b"), S("H*2vuXp#5Lc")}};
    ac_batch_result result;
    WARD_CHECK(acct_batch_update(f->d, view, &monitor, items, count, &result) == expected);
    acct_view_drop(&view);
    if (expected) {
        if (f->change == REVOKED)
            --f->who.session;
        ac_tx_result old;
        WARD_CHECK(!acct_cancel_op(f->d, id, &old) && old.outcome == AC_TX_OLD);
    } else
        WARD_CHECK(result.receipt.outcome == AC_TX_NEW);
    WARD_CHECK(!acct_archive_close(&f->d) && !acct_archive_open(&f->cfg, f->root, NULL, &f->d));
    return 0;
}

static int policy(int root)
{
    fixture f;
    WARD_CHECK(!start(&f, root));
    acct_id id;
    WARD_CHECK(!fixture_ledger(f.d, S("a"), &f.who, ++f.next, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL,
                               NULL, &id));
    WARD_CHECK(!fixture_ledger(f.d, S("b"), &f.who, ++f.next, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL,
                               NULL, &id));
    WARD_CHECK(!check_group(f.d, 0));
    ++f.next;
    for (uint64_t i = 1; i <= 5; ++i) {
        ++f.who.now;
        WARD_CHECK(!fixture_ledger(f.d, S("b"), &f.who, ++f.next, i, i, AC_EXEC_LOCAL_FINAL,
                                   AC_FAIL_WRONG, NULL, &id));
    }
    WARD_CHECK(!batch(&f, 2, ACCT_DENIED) && f.calls == 1);
    WARD_CHECK(f.d->current->ids.rows[1].credential == 1 &&
               f.d->current->ids.rows[2].credential == 1);
    WARD_CHECK(!fixture_ledger(f.d, S("b"), &f.who, ++f.next, 6, 6, AC_EXEC_ADMIN_CLEAR,
                               AC_FAIL_NEUTRAL, NULL, &id));
    f.external = 1;
    WARD_CHECK(!batch(&f, 2, ACCT_OK) && f.calls == 2);
    WARD_CHECK(f.d->current->ids.rows[1].credential == 2 &&
               f.d->current->ids.rows[2].credential == 2);
    WARD_CHECK(!close_all(&f));
    return 0;
}

static int clocks(int root)
{
    fixture f;
    WARD_CHECK(!start(&f, root));
    WARD_CHECK(!batch(&f, 1, ACCT_RECOVERY) && !f.calls);
    acct_id id;
    WARD_CHECK(!fixture_ledger(f.d, S("a"), &f.who, ++f.next, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL,
                               NULL, &id));
    WARD_CHECK(!fixture_ledger(f.d, S("b"), &f.who, ++f.next, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL,
                               NULL, &id));
    f.boot = 2;
    WARD_CHECK(!batch(&f, 1, ACCT_RECOVERY));
    f.boot = 1;
    static const struct {
        unsigned fault;
        unsigned count;
        acct_rc expected;
    } cases[] = {{1, 1, ACCT_RECOVERY},
                 {2, 1, ACCT_RECOVERY},
                 {3, 1, ACCT_RECOVERY},
                 {4, 1, ACCT_CONFLICT},
                 {4, 2, ACCT_CONFLICT},
                 {5, 1, ACCT_CONFLICT},
                 {5, 2, ACCT_CONFLICT},
                 {6, 1, ACCT_RECOVERY},
                 {7, 1, ACCT_RECOVERY},
                 {FINAL_ROLLBACK, 2, ACCT_CONFLICT},
                 {REVOKED, 1, ACCT_DENIED},
                 {FORGOT_GRANT, 1, ACCT_DENIED},
                 {EMPTY_CONFIG, 1, ACCT_CONFLICT},
                 {EARLY_ROW, 2, ACCT_DENIED},
                 {LATE_SAMPLE, 2, ACCT_DENIED},
                 {EXPIRED, 1, ACCT_DENIED}};
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        f.change = cases[i].fault;
        WARD_CHECK(!batch(&f, cases[i].count, cases[i].expected));
        WARD_CHECK(f.d->tx.epoch == 3 && f.d->current->ids.rows[1].credential == 1 &&
                   f.d->current->ids.rows[2].credential == 1);
    }
    WARD_CHECK(!close_all(&f));
    return 0;
}

static int rules(int root)
{
    fixture f;
    WARD_CHECK(!start(&f, root));
    acct_id id;
    WARD_CHECK(!fixture_ledger(f.d, S("a"), &f.who, ++f.next, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL,
                               NULL, &id));
    for (size_t i = AC_LOCK_PERSIST; i < AC_RULES; ++i) {
        if (i == AC_LOCK_CLOCK)
            continue;
        f.service.rules[i].value ^= 1u;
        WARD_CHECK(!batch(&f, 1, ACCT_CONFLICT) && !f.calls);
        f.service.rules[i].value ^= 1u;
    }
    /* An ordinary failure arriving after preparation invalidates the whole
     * write view. The settlement survives and no credential is replaced. */
    f.interleave = 1;
    WARD_CHECK(!batch(&f, 1, ACCT_CONFLICT) && f.calls == 1);
    ac_fail_view v;
    WARD_CHECK(!fixture_ledger(f.d, S("a"), &f.who, 0, 100, 0, AC_EXEC_ADMIN_QUERY, AC_FAIL_NEUTRAL,
                               &v, &id));
    WARD_CHECK(v.count == 1 && v.revision == 2 && f.d->current->ids.rows[1].credential == 1);
    WARD_CHECK(!close_all(&f));
    return 0;
}

static int restricted(int root)
{
    fixture f;
    WARD_CHECK(!start(&f, root));
    acct_id id;
    WARD_CHECK(!fixture_ledger(f.d, S("a"), &f.who, ++f.next, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL,
                               NULL, &id));
    WARD_CHECK(!fixture_ledger(f.d, S("a"), &f.who, ++f.next, 1, 1, AC_EXEC_LOCAL_FINAL,
                               AC_FAIL_WRONG, NULL, &id));
    for (uint64_t boot = 2; boot <= 4; ++boot) {
        ++f.who.now;
        f.floor = f.who.now - 1;
        f.boot = boot;
        ledger_monitor m;
        WARD_CHECK(ledger_prepare(&m, f.d, S("a"), &f.who, 1, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL));
        m.source.boot_floor = f.floor;
        m.event.now = (ac_fail_time){boot, 1, 0, AC_TIME_UNKNOWN};
        WARD_CHECK(!ledger_call(f.d, S("a"), &m, ++f.next, NULL, &id));
    }
    WARD_CHECK(!batch(&f, 1, ACCT_RECOVERY) && !f.calls);
    ledger_monitor m;
    WARD_CHECK(ledger_prepare(&m, f.d, S("a"), &f.who, 1, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL));
    m.source.boot_floor = f.floor;
    m.event.now = (ac_fail_time){f.boot, f.who.now - f.floor, 10000 + f.who.now, AC_TIME_RESTORED};
    WARD_CHECK(!ledger_call(f.d, S("a"), &m, ++f.next, NULL, &id));
    WARD_CHECK(!batch(&f, 1, ACCT_OK) && f.calls == 1);
    WARD_CHECK(!close_all(&f));
    return 0;
}

int main(void)
{
    if (!geteuid())
        return 77;
    WARD_CHECK(!isolated(policy));
    WARD_CHECK(!isolated(clocks) && !isolated(rules) && !isolated(restricted));
    return 0;
}
