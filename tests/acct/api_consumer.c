#include <ward/acct.h>

/* Ordinary C99 consumer. The trusted adapter supplies bound, opaque inputs
 * from a request whose original number has already been delivered. */
acct_rc api_consume(acct_domain *d, const acct_actor *actor, const acct_query *query,
                    const acct_intent *intent, acct_result *result);

acct_rc api_consume(acct_domain *d, const acct_actor *actor, const acct_query *query,
                    const acct_intent *intent, acct_result *result)
{
    acct_plan *plan = NULL;
    acct_view *view = NULL;
    acct_summary summary;
    acct_issues issues;
    acct_rc rc = acct_snapshot(d, actor, query, &view);
    if (rc == ACCT_OK)
        rc = acct_status(view, &summary);
    if (rc == ACCT_OK)
        rc = acct_verify(view, &issues);
    if (rc == ACCT_OK && (issues.count || issues.truncated || !summary.epoch))
        rc = ACCT_FORMAT;
    if (rc == ACCT_OK)
        rc = acct_prepare(d, actor, view, intent, &plan);
    acct_view_drop(&view);
    if (rc == ACCT_OK)
        rc = acct_apply(d, actor, &plan, result);
    acct_plan_drop(&plan);
    return rc;
}
