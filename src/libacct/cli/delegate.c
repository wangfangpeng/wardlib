#include "executor.h"
#include "admin.h"

/* The normal workspace front end cannot manufacture this grant. */
int cli_delegate(acct_domain *domain, const acct_actor *actor, char *const *args, size_t n)
{
    ac_change change;
    if (cli_member_command(args, n, &change))
        return 2;
    acct_plan *plan = NULL;
    acct_id id = {0};
    acct_rc rc = ac_api_member_plan(domain, actor, &change, &id, &plan);
    if (rc)
        return 1;
    acct_result result = {0};
    rc = acct_apply(domain, actor, &plan, &result);
    if (rc)
        return cli_uncertain(&id);
    return result.phase == ACCT_NEW ? 0 : 1;
}
