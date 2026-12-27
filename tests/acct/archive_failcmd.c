#include "archive_fixture.h"
#include "archive_failcmd_fixture.h"
#include "failcmd.h"

static int direct(int root)
{
    acct_execution who = {
        .grant = 1, .service = 2, .session = 3, .now = 10, .expires = 1000, .role = ACCT_ADMIN};
    acct_config cfg = {
        .key = {9, 8, 7}, .current = current, .context = &who, .retention = 20, .gshadow = 1};
    acct_domain *d = NULL;
    acct_id id;
    WARD_CHECK(!acct_archive_open(&cfg, root, seed, &d));
    WARD_CHECK(!fixture_ledger(d, S("a"), &who, 1, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL, NULL, &id));
    WARD_CHECK(
        !fixture_ledger(d, S("a"), &who, 2, 10, 1, AC_EXEC_LOCAL_FINAL, AC_FAIL_WRONG, NULL, &id));
    ac_dispatch_result out;
    WARD_CHECK(!fixture_failcmd(d, S("a"), &who, 0, 11, 0, 0, &out));
    WARD_CHECK(out.kind == AC_CMD_QUERY_FAILURE && out.failure.count == 1 &&
               out.failure.revision == 2);
    WARD_CHECK(!check_users(d, 3, 10) && !check_group(d, 0));
    WARD_CHECK(!fixture_failcmd(d, S("a"), &who, 4, 12, 2, 1, &out));
    WARD_CHECK(out.id.number.number == 4 && out.id.scope == ACCT_FAILURES && !out.failure.revision);
    WARD_CHECK(!acct_archive_close(&d) && !acct_archive_open(&cfg, root, NULL, &d));
    WARD_CHECK(
        !fixture_ledger(d, S("a"), &who, 5, 13, 3, AC_EXEC_LOCAL_FINAL, AC_FAIL_WRONG, NULL, &id));
    WARD_CHECK(!fixture_failcmd(d, S("a"), &who, 4, 12, 2, 1, &out));
    WARD_CHECK(out.id.number.number == 4 && !out.failure.revision && d->tx.last_request == 5);
    WARD_CHECK(!fixture_failcmd(d, S("a"), &who, 0, 11, 0, 0, &out));
    WARD_CHECK(out.failure.count == 1 && out.failure.revision == 4 && !out.id.request);
    WARD_CHECK(!acct_archive_close(&d));
    return 0;
}

static acct_rc alternate(void *ctx, const acct_view *v, const ac_dispatch_failure *call,
                         ac_fail_view *out)
{
    (void)ctx;
    (void)v;
    (void)call;
    (void)out;
    return ACCT_OK;
}

static int limits(int root)
{
    acct_execution who = {
        .grant = 1, .service = 2, .session = 3, .now = 10, .expires = 100, .role = ACCT_ADMIN};
    acct_config cfg = {
        .key = {9, 8, 7}, .current = current, .context = &who, .retention = 20, .gshadow = 1};
    acct_domain *d = NULL, *other = NULL;
    acct_id id;
    WARD_CHECK(!acct_archive_open(&cfg, root, seed, &d) && !acct_open(&cfg, seed, &other));
    WARD_CHECK(!fixture_ledger(d, S("a"), &who, 1, 0, 0, AC_EXEC_NONE, AC_FAIL_NEUTRAL, NULL, &id));
    WARD_CHECK(
        !fixture_ledger(d, S("a"), &who, 2, 10, 1, AC_EXEC_LOCAL_FINAL, AC_FAIL_WRONG, NULL, &id));
    ac_dispatch_result out;
    command_monitor c = {.request = 3};
    WARD_CHECK(
        ledger_prepare(&c.monitor, d, S("a"), &who, 12, 2, AC_EXEC_ADMIN_CLEAR, AC_FAIL_NEUTRAL));
    const ac_span args[] = {S("faillock"), S("--user"), S("a"), S("--reset")};
    ac_archive_failcmd route = {other, &c, command_resolve};
    ac_dispatch_profile profile = {.domain = d, .context = &route, .failure = alternate};
    WARD_CHECK(ac_dispatch_run(&profile, args, 4, 12, 70, &out) == ACCT_DENIED);
    profile.failure = ac_failcmd_run;
    WARD_CHECK(ac_dispatch_run(&profile, args, 4, 12, 70, &out) == ACCT_DENIED);
    profile.failure = ac_archive_failcmd_run;
    WARD_CHECK(ac_dispatch_run(&profile, args, 4, 12, 70, &out) == ACCT_INVALID);
    route.domain = d;
    acct_view *view = NULL;
    WARD_CHECK(!acct_snapshot(d, NULL, &view));
    ac_dispatch_failure call = {AC_CMD_RESET_FAILURE, S("a"), 1, 3, 12, 70, &id};
    ac_fail_view v;
    WARD_CHECK(ac_archive_failcmd_run(&route, view, &call, NULL) == ACCT_INVALID && !id.request);
    WARD_CHECK(ac_archive_failcmd_run(&route, view, NULL, &v) == ACCT_INVALID);
    WARD_CHECK(ac_archive_failcmd_run(NULL, view, &call, &v) == ACCT_INVALID);
    WARD_CHECK(ac_archive_failcmd_run(&route, NULL, &call, &v) == ACCT_INVALID);
#define BAD_CALL(action, expected)                                                                 \
    do {                                                                                           \
        ac_dispatch_failure invalid = call;                                                        \
        action;                                                                                    \
        WARD_CHECK(ac_archive_failcmd_run(&route, view, &invalid, &v) == (expected));              \
        WARD_CHECK(!id.request && !v.revision);                                                    \
    } while (0)
    BAD_CALL(invalid.issued = NULL, ACCT_INVALID);
    BAD_CALL(invalid.kind = AC_CMD_EDIT, ACCT_INVALID);
    BAD_CALL(invalid.request = 0, ACCT_INVALID);
    BAD_CALL(invalid.until = 0, ACCT_INVALID);
    BAD_CALL(invalid.uid++, ACCT_CONFLICT);
    BAD_CALL(invalid.epoch++, ACCT_CONFLICT);
    BAD_CALL(invalid.until = who.now, ACCT_DENIED);
    BAD_CALL(invalid.until = who.expires + 1, ACCT_DENIED);
    BAD_CALL(invalid.request++, ACCT_NOT_FOUND);
    route.resolve = NULL;
    BAD_CALL(invalid.epoch++, ACCT_INVALID);
#undef BAD_CALL
    acct_view_drop(&view);
    WARD_CHECK(command_run(d, S("a"), &c, 12, 70, 1, &out) == ACCT_DENIED);
    WARD_CHECK(command_run(d, S("missing"), &c, 12, 70, 1, &out) == ACCT_NOT_FOUND);
#define REJECT(action, expected)                                                                   \
    do {                                                                                           \
        WARD_CHECK(ledger_prepare(&c.monitor, d, S("a"), &who, 12, 2, AC_EXEC_ADMIN_CLEAR,         \
                                  AC_FAIL_NEUTRAL));                                               \
        c.monitor.grant.expires = 70;                                                              \
        action;                                                                                    \
        WARD_CHECK(command_run(d, S("a"), &c, 12, 70, 1, &out) == (expected));                     \
        WARD_CHECK(!out.id.request && !out.failure.revision && d->tx.epoch == 3);                  \
    } while (0)
    REJECT(c.monitor.source.clock = NULL, ACCT_DENIED);
    REJECT(c.monitor.source.grant = NULL, ACCT_DENIED);
    REJECT(c.monitor.source.observe = NULL, ACCT_DENIED);
    REJECT(c.monitor.grant.scope.intent.operation = 0, ACCT_DENIED);
    REJECT(c.monitor.source.owner.account++, ACCT_DENIED);
    REJECT(c.monitor.grant.scope.actor.service++, ACCT_DENIED);
    REJECT(c.monitor.grant.scope.intent.use = AC_EXEC_LOCAL_FINAL, ACCT_DENIED);
    REJECT(c.monitor.grant.scope.actor.session++, ACCT_DENIED);
    REJECT(c.monitor.source.policy.persistent = 0, ACCT_RECOVERY);
    REJECT(c.monitor.time_status = AC_EX_UNAVAILABLE, ACCT_IO);
    REJECT(c.monitor.advance = &who.now; c.monitor.late = 70, ACCT_DENIED);
#undef REJECT
    WARD_CHECK(!ledger_prepare(&c.monitor, d, S("missing"), &who, 12, 2, AC_EXEC_ADMIN_CLEAR,
                               AC_FAIL_NEUTRAL));
    WARD_CHECK(
        ledger_prepare(&c.monitor, d, S("a"), &who, 13, 0, AC_EXEC_ADMIN_QUERY, AC_FAIL_NEUTRAL));
    c.monitor.grant.expires = 80;
    c.monitor.advance = &who.now;
    c.monitor.late = 80;
    WARD_CHECK(command_run(d, S("a"), &c, 13, 80, 0, &out) == ACCT_DENIED && !out.failure.revision);
    WARD_CHECK(
        ledger_prepare(&c.monitor, d, S("a"), &who, 12, 2, AC_EXEC_ADMIN_CLEAR, AC_FAIL_NEUTRAL));
    c.monitor.source.boot_floor = 5;
    c.monitor.event.now.mono -= 5;
    c.monitor.grant.expires = 85;
    WARD_CHECK(!command_run(d, S("a"), &c, 12, 90, 1, &out));
    WARD_CHECK(out.id.request == 3 && !out.failure.revision);
    WARD_CHECK(!acct_archive_close(&d));
    acct_close(&other);
    return 0;
}

int main(void)
{
    if (!geteuid())
        return 77;
    WARD_CHECK(!isolated(direct) && !isolated(limits));
    return 0;
}
