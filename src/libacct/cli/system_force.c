#include "executor.h"
#include "api_state.h"
#include "settings.h"

/* The trusted executor dispatches this operation from its monitor grant.
 * The installed name, command arguments, and defaults file cannot mint it. */
int cli_system_force(acct_domain *domain, const acct_actor *actor, char *const *args, size_t n)
{
    if (!domain || !actor || !args || !n || actor->allowed != AC_API_SYSTEM_FORCE)
        return 2;
    acct_actor pinned = *actor;
    acct_query q = {0};
    acct_view *view = NULL;
    acct_summary summary;
    cli_config cfg;
    ac_scratch index;
    cli_request request;
    int code = 1;
    if (acct_snapshot(domain, &pinned, &q, &view) == ACCT_OK &&
        acct_status(view, &summary) == ACCT_OK && ac_api_read_index(view, &index) == ACCT_OK &&
        !cli_settings(view, NULL, &cfg)) {
        cfg.force = &domain->cfg.system_force;
        code = cli_parse("groupadd", args, n, &index, &cfg, &request);
        if (!code && !request.system_force)
            code = 2;
        if (!code && request.mode == CLI_UNCHANGED)
            code = ac_api_force_noop(view) != ACCT_OK;
    }
    acct_view_drop(&view);
    if (!code && request.mode == CLI_EDIT)
        return cli_commit(domain, &pinned, &request, summary.epoch, cfg.generation);
    return code;
}
