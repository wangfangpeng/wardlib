#include "batch_failure.h"
#include "domain_internal.h"

/* Fail closed on a stale service policy even when no failures are present.
 * Location and clock identifiers are service-wide facts checked by the
 * policy resolver; the archived reducer owns these numeric restrictions. */
static int matches(const ac_fail_policy *p, const ac_rule_value *rules)
{
    return p->persistent == rules[AC_LOCK_PERSIST].value &&
           p->deny == rules[AC_LOCK_THRESHOLD].value &&
           p->interval == rules[AC_LOCK_INTERVAL].value &&
           p->duration == rules[AC_LOCK_DURATION].value &&
           (uint64_t)!p->even_deny_root == rules[AC_LOCK_ROOT_EXEMPT].value &&
           p->root_override == rules[AC_LOCK_ROOT_OVERRIDE].value &&
           p->root_duration == rules[AC_LOCK_ROOT_DURATION].value &&
           p->max_boots == rules[AC_LOCK_BOOT_LIMIT].value &&
           p->max_wait == rules[AC_LOCK_WAIT_LIMIT].value &&
           p->tolerance == rules[AC_LOCK_TOLERANCE].value;
}

acct_rc ac_batch_failure(const acct_view *snapshot, size_t index, const ac_id_snapshot *subject,
                         const acct_execution *who, ac_credential_source *src,
                         ac_batch_clock *clock)
{
    const ac_fail_state *state = NULL;
    acct_rc rc = acct_failure_state(snapshot, index, &state);
    if (rc || !state)
        return rc;
    ac_fail_time now = src->failure_time;
    if (now.boot != src->view.boot || now.boot != state->at.boot || who->now < src->boot_floor ||
        now.mono < who->now - src->boot_floor || now.mono >= who->expires - src->boot_floor)
        return ACCT_RECOVERY;
    /* These two sums are bounded by the domain grant. A shorter row
     * expiry narrows the deadline for the entire batch, including finish. */
    uint64_t observed = src->boot_floor + now.mono;
    if (clock->boot && (clock->boot != now.boot || clock->floor != src->boot_floor ||
                        observed < clock->limits.observed))
        return ACCT_CONFLICT;
    if (!src->view.grant)
        return ACCT_DENIED;
    uint64_t until = who->expires;
    if (src->view.grant->expires < who->expires - src->boot_floor)
        until = src->boot_floor + src->view.grant->expires;
    if (clock->boot && clock->limits.until < until)
        until = clock->limits.until;
    if (observed >= until)
        return ACCT_DENIED;
    ac_service_policy policy;
    if (ac_policy_resolve(src->view.services, src->view.service_count, who->service, &policy,
                          NULL) ||
        !matches(&state->policy, policy.rules))
        return ACCT_CONFLICT;
    const ac_subject *row = &subject->target;
    ac_fail_target target = {.owner = row->owner,
                             .binding = subject->version.epoch,
                             .credential = row->credential,
                             .config = subject->version.config,
                             .uid = row->uid,
                             .disabled = row->disabled,
                             .marked = row->marked};
    ac_fail_view view;
    if (ac_fail_query(state, &target, now, &view) != AC_FAIL_OK || view.restricted)
        return ACCT_RECOVERY;
    if (clock->revision[index] && view.revision != clock->revision[index])
        return ACCT_CONFLICT;
    clock->boot = now.boot;
    clock->floor = src->boot_floor;
    clock->revision[index] = view.revision;
    clock->limits = (acct_deadline){observed, until};
    src->view.failure_locked = view.locked;
    src->view.now = now.mono;
    return ACCT_OK;
}
