#include "failcmd.h"
#include "domain_internal.h"

#include <string.h>

typedef struct {
    ac_failcmd route;
    ac_dispatch_failure call;
    ac_fail_view view;
} command;

acct_rc ac_failcmd_status(ac_ledger_rc rc)
{
    switch (rc) {
    case AC_LEDGER_OK:
    case AC_LEDGER_REPEATED:
        return ACCT_OK;
    case AC_LEDGER_INVALID:
        return ACCT_INVALID;
    case AC_LEDGER_CONFLICT:
        return ACCT_CONFLICT;
    case AC_LEDGER_LIMIT:
        return ACCT_LIMIT;
    case AC_LEDGER_IO:
        return ACCT_IO;
    case AC_LEDGER_RESTRICTED: /* A trusted clock checkpoint is required. */
    case AC_LEDGER_RECOVERY:
        return ACCT_RECOVERY;
    default:
        return ACCT_DENIED;
    }
}

/* All work here is ordered domain -> local ledger. An operation number is
 * just an index. The ledger must obtain the exact grant independently. */
static acct_rc visit(void *context, const ac_id_snapshot *subject, const acct_execution *who,
                     uint64_t epoch)
{
    command *cmd = context;
    const ac_dispatch_failure *call = &cmd->call;
    const ac_subject *target = &subject->target;
    if (epoch != call->epoch || target->uid != call->uid || target->size != call->name.size ||
        memcmp(target->name, call->name.data, call->name.size))
        return ACCT_CONFLICT;
    if (who->now >= call->until || call->until > who->expires)
        return ACCT_DENIED;
    ac_ledger *ledger = NULL;
    uint64_t operation = 0;
    acct_rc rc =
        cmd->route.resolve(cmd->route.context, target->owner, call->request, &ledger, &operation);
    if (rc)
        return rc;
    if (!ledger || !operation)
        return ACCT_DENIED;
    ac_exec_intent intent = {call->kind == AC_CMD_QUERY_FAILURE ? AC_EXEC_ADMIN_QUERY
                                                                : AC_EXEC_ADMIN_CLEAR,
                             target->owner, call->request, operation};
    ac_ledger_scope scope = {.owner = target->owner,
                             .epoch = epoch,
                             .config = subject->version.config,
                             .credential = target->credential,
                             .runtime = target->runtime,
                             .grant = who->grant,
                             .service = who->service,
                             .session = who->session,
                             .observed = who->now,
                             .until = call->until,
                             .uid = target->uid,
                             .rgid = who->real_gid,
                             .egid = who->effective_gid,
                             .disabled = target->disabled,
                             .marked = target->marked};
    return ac_failcmd_status(ac_ledger_admin(ledger, &intent, &scope, &cmd->view));
}

acct_rc ac_failcmd_run(void *context, const acct_view *view, const ac_dispatch_failure *call,
                       ac_fail_view *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_fail_view){0};
    if (!context || !view || !call || !call->request || !call->until ||
        (call->kind != AC_CMD_QUERY_FAILURE && call->kind != AC_CMD_RESET_FAILURE))
        return ACCT_INVALID;
    command cmd = {.route = *(const ac_failcmd *)context, .call = *call};
    if (!cmd.route.resolve)
        return ACCT_INVALID;
    acct_rc rc = acct_bound_subject(cmd.route.domain, view, cmd.call.name, &cmd, visit);
    if (!rc)
        *out = cmd.view;
    return rc;
}
