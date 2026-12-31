#include "api_state.h"
#include "api_disk.h"

#include <string.h>

static int same_domain(ac_domain left, ac_domain right)
{
    return left.id == right.id && left.root == right.root && left.ns == right.ns;
}

static int same_owner(ac_owner left, ac_owner right)
{
    return left.account == right.account && left.serial == right.serial &&
           same_domain(left.domain, right.domain);
}

/* Never supply the requested name to the monitor. It must derive the
 * principal from its own trusted context, outside any account table lock. */
static acct_rc identify(acct_domain *d, const acct_actor *actor, ac_api_self *self,
                        acct_actor *fresh)
{
    acct_actor claim = *actor;
    *self = (ac_api_self){0};
    d->sampling = 1;
    acct_rc rc = d->cfg.self_identity(d->cfg.context, &claim, self);
    d->sampling = 0;
    if (rc != ACCT_OK || !self->real_uid || self->effective_uid != self->real_uid ||
        !self->owner.account || !self->owner.serial ||
        !same_domain(self->owner.domain, d->store->key) || self->grant != actor->grant ||
        self->session != actor->session || self->service != actor->service)
        return ACCT_DENIED;
    return ac_api_authorize(d, actor, ACCT_SELF_AGE, fresh);
}

/* The first pass pins a generation. Only the second pass projects anything
 * from shadow. A missing account and a different principal are indistinguishable. */
static acct_rc project(ac_api_store *s, ac_span name, const ac_api_self *self, uint64_t *epoch,
                       int64_t *days)
{
    acct_rc rc = ad_enter(s, 0);
    if (rc)
        return rc;
    rc = ad_load(s, 0);
    if (!rc && days && s->active.ids.version.epoch != *epoch)
        rc = ACCT_CONFLICT;
    ac_id_snapshot current;
    if (!rc &&
        (ac_id_read(&s->active.ids, name, &current) != AC_ID_OK ||
         !same_owner(self->owner, current.target.owner) || current.target.uid != self->real_uid))
        rc = ACCT_DENIED;
    if (!rc && !days)
        *epoch = s->active.ids.version.epoch;
    if (!rc && days) {
        ac_record row;
        if (ac_image_find(&s->active, AC_SHADOW, name, &row, NULL) != AC_ID_OK)
            rc = ACCT_FORMAT;
        else
            for (size_t i = 0; i < 6; ++i)
                days[i] = row.fields[i + 2].size ? (int64_t)row.number[i + 2] : -1;
    }
    return ad_leave(s, rc);
}

acct_rc ac_api_self_age(acct_domain *d, const acct_actor *a, ac_span name, int64_t days[6])
{
    if (!days)
        return ACCT_INVALID;
    memset(days, 0, 6 * sizeof(*days));
    if (!d || !a || !name.data || name.size > AC_ID_NAME_MAX || !ac_name_valid(name))
        return ACCT_INVALID;
    char pinned[AC_ID_NAME_MAX];
    memcpy(pinned, name.data, name.size);
    name.data = pinned;

    acct_actor claimed, first, final;
    acct_rc rc = ac_api_authorize(d, a, ACCT_SELF_AGE, &claimed);
    ac_api_self bound, verified;
    if (!rc)
        rc = identify(d, &claimed, &bound, &first);
    uint64_t epoch = 0;
    if (!rc)
        rc = project(d->store, name, &bound, &epoch, NULL);
    if (!rc)
        rc = identify(d, &first, &verified, &final);
    if (!rc && (!same_owner(verified.owner, bound.owner) || verified.real_uid != bound.real_uid))
        rc = ACCT_DENIED;
    int64_t values[6] = {0};
    if (!rc)
        rc = project(d->store, name, &verified, &epoch, values);
    if (!rc)
        memcpy(days, values, sizeof(values));
    return rc;
}
