#include "archive_failcmd.h"
#include "archive_book.h"
#include "failcmd.h"

typedef struct {
    ac_archive_failcmd route;
    ac_dispatch_failure call;
    ac_failure_effect effect;
    ac_fail_view result;
    acct_id prior;
} command;

static acct_rc visit(void *ctx, const ac_id_snapshot *subject, const acct_execution *who,
                     uint64_t epoch)
{
    command *cmd = ctx;
    const ac_dispatch_failure *call = &cmd->call;
    if (epoch != call->epoch || subject->target.uid != call->uid)
        return ACCT_CONFLICT;
    if (who->now >= call->until || call->until > who->expires)
        return ACCT_DENIED;
    cmd->effect.until = call->until;
    ac_owner owner = subject->target.owner;
    acct_ledger_source source = {0};
    uint64_t number = 0;
    acct_rc rc = cmd->route.resolve(cmd->route.context, owner, call->request, &source, &number,
                                    &cmd->effect.request);
    if (rc)
        return rc;
    if (!number || !source.clock || !source.grant || !source.observe)
        return ACCT_DENIED;
    int query = call->kind == AC_CMD_QUERY_FAILURE;
    ac_exec_intent intent = {query ? AC_EXEC_ADMIN_QUERY : AC_EXEC_ADMIN_CLEAR, owner,
                             call->request, number};
    ac_ledger_rc status = ac_archive_bound(cmd->route.domain, subject, who, epoch, &source, &intent,
                                           &cmd->effect, query ? &cmd->result : NULL, &cmd->prior);
    return ac_failcmd_status(status);
}

acct_rc ac_archive_failcmd_run(void *context, const acct_view *view,
                               const ac_dispatch_failure *call, ac_fail_view *out)
{
    if (call && call->issued)
        *call->issued = (acct_id){0};
    if (!out)
        return ACCT_INVALID;
    *out = (ac_fail_view){0};
    if (!context || !view || !call || !call->request || !call->until ||
        (call->kind != AC_CMD_QUERY_FAILURE && call->kind != AC_CMD_RESET_FAILURE))
        return ACCT_INVALID;
    command cmd = {.route = *(const ac_archive_failcmd *)context, .call = *call};
    if (!cmd.route.resolve || (call->kind == AC_CMD_RESET_FAILURE && !call->issued))
        return ACCT_INVALID;
    acct_rc rc = acct_domain_visit(cmd.route.domain, view, cmd.call.name, &cmd, visit, &cmd.effect);
    if (cmd.effect.id.number.number) {
        *cmd.call.issued = cmd.effect.id;
        if (rc)
            return ACCT_RECOVERY;
    }
    if (!rc) {
        if (cmd.call.kind == AC_CMD_QUERY_FAILURE)
            *out = cmd.result;
        else if (cmd.prior.number.number)
            *cmd.call.issued = cmd.prior;
    }
    return rc;
}
