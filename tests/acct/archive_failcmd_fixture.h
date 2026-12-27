#ifndef WARD_ACCT_ARCHIVE_FAILCMD_FIXTURE_H
#define WARD_ACCT_ARCHIVE_FAILCMD_FIXTURE_H
#include "archive_failcmd.h"
#include "archive_ledger_fixture.h"

typedef struct {
    ledger_monitor monitor;
    uint64_t request;
    acct_rc status;
} command_monitor;

static acct_rc command_resolve(void *ctx, ac_owner owner, uint64_t ticket,
                               acct_ledger_source *source, uint64_t *number, uint64_t *request)
{
    command_monitor *c = ctx;
    if (!owner.account || c->monitor.grant.scope.intent.request != ticket)
        return ACCT_NOT_FOUND;
    *source = c->monitor.source;
    *number = c->monitor.grant.scope.intent.operation;
    *request = c->request;
    return c->status;
}

static acct_rc command_run(acct_domain *d, ac_span name, command_monitor *c, uint64_t ticket,
                           uint64_t until, int reset, ac_dispatch_result *out)
{
    const ac_span args[] = {{"faillock", 8}, {"--user", 6}, name, {"--reset", 7}};
    ac_archive_failcmd route = {d, c, command_resolve};
    const ac_dispatch_profile profile = {
        .domain = d, .context = &route, .failure = ac_archive_failcmd_run};
    return ac_dispatch_run(&profile, args, reset ? 4 : 3, ticket, until, out);
}

static acct_rc fixture_failcmd(acct_domain *d, ac_span name, const acct_execution *who,
                               uint64_t request, uint64_t ticket, uint64_t revision, int reset,
                               ac_dispatch_result *out)
{
    *out = (ac_dispatch_result){0};
    command_monitor c = {.request = request};
    if (!ledger_prepare(&c.monitor, d, name, who, ticket, revision,
                        reset ? AC_EXEC_ADMIN_CLEAR : AC_EXEC_ADMIN_QUERY, AC_FAIL_NEUTRAL))
        return ACCT_NOT_FOUND;
    return command_run(d, name, &c, ticket, who->expires, reset, out);
}
#endif
