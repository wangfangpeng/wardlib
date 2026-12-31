#include <ward/acct.h>

/* Compile-only external client. No main, library definitions, private headers
 * or real input. A trusted caller owns all opaque inputs and output buffers.
 * Delivery, binding and pending-result inspection belong to the caller.
 * Callers reset the opaque summary and result buffers before each sample
 * call and never assume old contents survive a failure. Delivery records
 * the original ID before the snapshot. Binding takes its preconditions from
 * that view. Both borrowed inputs stay live through preparation. */
typedef struct {
    acct_rc (*deliver)(const acct_id *id, const acct_query **query);
    acct_rc (*bind)(const acct_id *id, const acct_view *view, const acct_intent **intent);
    int (*pending)(const acct_result *result);
} pre03_adapter;

acct_rc pre03_read(const acct_config *cfg, const acct_actor *actor, const acct_query *query,
                   acct_summary *summary);
acct_rc pre03_write(const acct_config *cfg, const acct_actor *actor, const acct_scope *scope,
                    const pre03_adapter *adapter, acct_id *issued, acct_result *result);

acct_rc pre03_read(const acct_config *cfg, const acct_actor *actor, const acct_query *query,
                   acct_summary *summary)
{
    acct_domain *domain = NULL;
    acct_view *view = NULL;
    acct_rc rc = acct_open(cfg, &domain);
    if (rc == ACCT_OK)
        rc = acct_snapshot(domain, actor, query, &view);
    if (rc == ACCT_OK)
        rc = acct_status(view, summary);
    acct_view_drop(&view);
    acct_close(&domain);
    return rc;
}

/* A failed lookup cannot establish non-commit. Retain the issued ID for
 * authorized recovery, even if the current domain must first be reopened. */
static acct_rc resolve(acct_domain *domain, const acct_actor *actor, const pre03_adapter *adapter,
                       const acct_id *issued, acct_result *result, acct_rc rc)
{
    if (rc == ACCT_UNKNOWN || rc == ACCT_IO || (rc == ACCT_OK && adapter->pending(result))) {
        rc = acct_lookup(domain, actor, issued, result);
        if (rc != ACCT_OK || adapter->pending(result))
            return ACCT_UNKNOWN;
    }
    return rc;
}

acct_rc pre03_write(const acct_config *cfg, const acct_actor *actor, const acct_scope *scope,
                    const pre03_adapter *adapter, acct_id *issued, acct_result *result)
{
    if (issued)
        *issued = (acct_id){{0}};
    if (!adapter || !adapter->deliver || !adapter->bind || !adapter->pending || !issued || !result)
        return ACCT_INVALID;
    acct_domain *domain = NULL;
    acct_view *view = NULL;
    acct_plan *plan = NULL;
    const acct_query *query = NULL;
    const acct_intent *intent = NULL;
    acct_rc rc = acct_open(cfg, &domain);
    if (rc == ACCT_OK)
        rc = acct_issue_op(domain, actor, scope, issued);
    if (rc != ACCT_OK)
        goto done;

    rc = adapter->deliver(issued, &query);
    if (rc == ACCT_OK && !query)
        rc = ACCT_INVALID;
    if (rc == ACCT_OK)
        rc = acct_snapshot(domain, actor, query, &view);
    if (rc == ACCT_OK)
        rc = adapter->bind(issued, view, &intent);
    if (rc == ACCT_OK && !intent)
        rc = ACCT_INVALID;
    if (rc == ACCT_OK)
        rc = acct_prepare(domain, actor, view, intent, &plan);
    acct_view_drop(&view);
    if (rc != ACCT_OK) {
        /* Resolve only the unused reservation. Keep the original preparation
         * error after confirmed cancellation. */
        acct_rc cancel = acct_cancel_op(domain, actor, issued, result);
        cancel = resolve(domain, actor, adapter, issued, result, cancel);
        if (cancel != ACCT_OK)
            rc = cancel;
    } else {
        /* Apply consumes the plan on every return. OK describes a completed
         * call, not a successful business decision. Inspect result separately. */
        rc = acct_apply(domain, actor, &plan, result);
        rc = resolve(domain, actor, adapter, issued, result, rc);
    }
done:
    acct_plan_drop(&plan);
    acct_close(&domain);
    return rc;
}
