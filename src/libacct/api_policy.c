#include "api_policy.h"
#include "api_failure.h"
#include "api_state.h"
#include <string.h>

/* Compare against the pinned target, never a freshly resolved spelling. */
static int bound(const ac_api_profile *profile, const ac_id_snapshot *expected)
{
    const ac_owner *a = &profile->owner, *b = &expected->target.owner;
    return profile->category >= AC_API_ROOT && profile->category <= AC_API_REGULAR &&
           (profile->category == AC_API_ROOT) == (expected->target.uid == 0) &&
           a->serial == b->serial && a->account == b->account && a->domain.root == b->domain.root &&
           a->domain.ns == b->domain.ns && a->domain.id == b->domain.id &&
           profile->config == expected->version.config;
}

static acct_rc select_target(const acct_view *v, ac_span name, ac_id_snapshot *id, ac_age *age)
{
    ac_id_result rc = ac_id_read(&v->image->ids, name, id);
    if (rc != AC_ID_OK)
        return rc == AC_ID_MISSING ? ACCT_NOT_FOUND : ACCT_FORMAT;
    ac_record row;
    ac_span text;
    if (ac_image_find(v->image, AC_SHADOW, name, &row, &text) != AC_ID_OK ||
        ac_age_read(text, name, age) != AC_POLICY_OK)
        return ACCT_FORMAT;
    /* Explicit generation flags can coexist with an imported marker. */
    if (id->target.marked)
        age->marked = 1;
    return ACCT_OK;
}

acct_rc ac_api_lifecycle(acct_domain *d, const acct_actor *a, const acct_view *v, ac_span name,
                         ac_api_life *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_api_life){0};
    if (!d || !a || !v || !name.data || name.size > AC_ID_NAME_MAX || !ac_name_valid(name))
        return ACCT_INVALID;
    if (v->domain != d || !v->image || v->scope.request || v->who.role != ACCT_ADMIN ||
        v->who.allowed || a->allowed || v->who.grant != a->grant || v->who.session != a->session ||
        v->who.service != a->service)
        return ACCT_DENIED;
    char pinned[AC_ID_NAME_MAX];
    memcpy(pinned, name.data, name.size);
    name.data = pinned;
    acct_actor who;
    acct_rc rc = ac_api_authorize(d, a, ACCT_ADMIN, &who);
    if (rc != ACCT_OK)
        return rc;
    if (who.expires > v->who.expires)
        who.expires = v->who.expires;
    if (who.now >= who.expires)
        return ACCT_DENIED;
    if (!d->cfg.profile || !d->cfg.clock)
        return ACCT_UNSUPPORTED;
    ac_id_snapshot id;
    ac_api_life result = {.epoch = v->summary.epoch};
    rc = select_target(v, name, &id, &result.age);
    if (rc != ACCT_OK)
        return rc;
    ac_api_profile profile = {0};
    ac_fail_time clock = {0};
    d->sampling = 1;
    rc = d->cfg.profile(d->cfg.context, &id, &profile);
    if (rc == ACCT_OK)
        rc = d->cfg.clock(d->cfg.context, &clock);
    d->sampling = 0;
    if (rc != ACCT_OK)
        return rc;
    if (!bound(&profile, &id))
        return ACCT_CONFLICT;
    if (!clock.boot || !clock.wall ||
        (clock.quality != AC_TIME_TRUSTED && clock.quality != AC_TIME_RESTORED))
        return ACCT_RECOVERY;
    /* Recheck the caller after both callbacks. The query checks expected_epoch
     * and computes failure state under a single read lock without checkpointing. */
    acct_actor final;
    rc = ac_api_authorize(d, &who, ACCT_ADMIN, &final);
    if (rc != ACCT_OK)
        return rc;
    ac_api_fail_call call = {.action = AFAIL_QUERY, .name = name, .expected_epoch = result.epoch};
    call.settings = d->cfg.failure_settings;
    rc = ac_api_fail_run(d->store, &final, &d->cfg.failure_policy, clock, &call);
    if (rc != ACCT_OK)
        return rc;
    if (call.view.clock_alert || call.view.restricted)
        return ACCT_RECOVERY;
    result.failures = call.view;
    result.category = profile.category;
    result.today = (int64_t)(clock.wall / 86400);
    if (ac_lifecycle(&result.age, result.today, id.target.disabled, call.view.locked,
                     &result.life) != AC_POLICY_OK)
        return ACCT_FORMAT;
    *out = result;
    return ACCT_OK;
}
