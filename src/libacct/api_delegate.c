#include "api_disk.h"
#include "api_ranges.h"
#include "api_state.h"
#include "ward_common.h"

#include <stdlib.h>
#include <string.h>

#if defined(ACCT_CORE) && !ACCT_CORE && defined(ACCT_GSHADOW) && ACCT_GSHADOW
enum { MEMBER_ENABLED = 1 };
#else
enum { MEMBER_ENABLED = 0 };
#endif

static int ordinary(uint64_t id)
{
    return id >= AC_HOST_FIRST && id <= AC_HOST_LAST;
}

/* The historical receipt may outlive either account. Validate allocation
 * order against the high-water marks, not against today's usernames. */
int ad_member_valid(const ac_member_stamp *s, uint64_t epoch, uint64_t issued)
{
    if (!s->generation || !ordinary(s->gid) || !ordinary(s->real_uid) || !ordinary(s->member_uid) ||
        !s->admin || !s->member || s->admin > issued || s->member > issued ||
        s->admin_serial < s->admin || s->member_serial < s->member || s->admin_serial > epoch ||
        s->member_serial > epoch)
        return 0;
    if (s->admin == s->member)
        return s->admin_serial == s->member_serial && s->real_uid == s->member_uid;
    if (s->real_uid == s->member_uid)
        return 0;
    if (s->admin < s->member)
        return s->admin_serial < s->member_serial &&
               s->member - s->admin <= s->member_serial - s->admin_serial;
    return s->admin_serial > s->member_serial &&
           s->admin - s->member <= s->admin_serial - s->member_serial;
}

int ad_member_same(const ac_member_stamp *a, const ac_member_stamp *b)
{
    return a->admin == b->admin && a->admin_serial == b->admin_serial && a->member == b->member &&
           a->member_serial == b->member_serial && a->gid == b->gid &&
           a->generation == b->generation && a->real_uid == b->real_uid &&
           a->member_uid == b->member_uid;
}

static int same_domain(ac_domain a, ac_domain b)
{
    return a.root == b.root && a.ns == b.ns && a.id == b.id;
}

int ac_api_member_allowed(const acct_domain *d, const acct_actor *a)
{
    const ac_member_grant *p = &d->cfg.member;
    return MEMBER_ENABLED && d->cfg.gshadow && d->cfg.member_current &&
           a->role == ACCT_GROUP_ADMIN && ac_member_mask(a->allowed) && a->allowed == p->mask &&
           p->grant == a->grant && p->service == a->service && p->session == a->session &&
           !p->effective_uid && p->request && p->until && p->domain.id &&
           ad_member_valid(&p->stamp, p->epoch, UINT64_MAX) &&
           (!d->store || same_domain(d->store->key, p->domain));
}

/* The monitor does not receive the requested group or target spelling.
 * A delegated request is tied to one immutable authority and action. */
acct_rc ac_api_member_current(acct_domain *d, const acct_actor *a, acct_actor *who)
{
    acct_actor first;
    acct_rc rc = ac_api_authorize(d, a, ACCT_GROUP_ADMIN, &first);
    if (rc)
        return rc;
    acct_actor input = first;
    ac_member_grant now = {0};
    const ac_member_grant *p = &d->cfg.member;
    d->sampling = 1;
    rc = d->cfg.member_current(d->cfg.context, &input, &now);
    d->sampling = 0;
    if (rc || now.effective_uid || !same_domain(p->domain, now.domain) || now.epoch != p->epoch ||
        now.mask != p->mask || now.request != p->request || now.until != p->until ||
        now.grant != p->grant || now.service != p->service || now.session != p->session ||
        !ad_member_same(&p->stamp, &now.stamp))
        return ACCT_DENIED;
    return ac_api_authorize(d, &first, ACCT_GROUP_ADMIN, who);
}

/* Require an explicit gshadow administrator. Membership alone never grants
 * this privilege, including when the target member is the administrator. */
static int listed(ac_span admins, const ac_subject *actor)
{
    for (size_t i = 0; i < admins.size;) {
        size_t end = i;
        while (end < admins.size && admins.data[end] != ',')
            ++end;
        if (end - i == actor->size && !memcmp(admins.data + i, actor->name, actor->size))
            return 1;
        i = end + 1;
    }
    return 0;
}

static acct_rc authorized(const acct_view *v, const ac_change *change)
{
    const ac_member_grant *policy = &v->domain->cfg.member;
    const ac_member_stamp *s = &policy->stamp;
    const ac_id_map *ids = &v->image->ids;
    if (ids->version.epoch != policy->epoch || v->sources->generation != s->generation)
        return ACCT_CONFLICT;
    if (!same_domain(ids->version.domain, policy->domain) ||
        !ad_member_valid(s, policy->epoch, ids->version.issued))
        return ACCT_DENIED;
    const ac_subject *actor = NULL;
    for (size_t i = 0; i < ids->count; ++i)
        if (ids->rows[i].owner.account == s->admin)
            actor = &ids->rows[i];
    ac_id_snapshot target;
    ac_record group, protected;
    if (!actor || actor->owner.serial != s->admin_serial || actor->uid != s->real_uid ||
        actor->disabled || !same_domain(actor->owner.domain, policy->domain) ||
        ac_id_read(ids, change->value, &target) != AC_ID_OK ||
        target.target.owner.account != s->member ||
        target.target.owner.serial != s->member_serial || target.target.uid != s->member_uid ||
        !same_domain(target.target.owner.domain, policy->domain) ||
        ac_image_find(v->image, AC_GROUP, change->name, &group, NULL) != AC_ID_OK ||
        group.number[2] != s->gid ||
        ac_image_find(v->image, AC_GSHADOW, change->name, &protected, NULL) != AC_ID_OK ||
        !listed(protected.fields[2], actor))
        return ACCT_DENIED;
    return ACCT_OK;
}

static acct_rc build(acct_domain *d, const ac_change *change, acct_plan *p)
{
    acct_view v = {.domain = d, .scope = p->scope, .who = p->who};
    v.image = calloc(1, sizeof(*v.image));
    v.sources = calloc(1, sizeof(*v.sources));
    p->image = calloc(1, sizeof(*p->image));
    acct_rc rc = v.image && v.sources && p->image ? ACCT_OK : ACCT_LIMIT;
    if (!rc)
        rc = ac_api_store_load(d->store, v.image, &p->epoch, v.sources, NULL);
    if (!rc)
        rc = authorized(&v, change);
    if (!rc) {
        ac_scratch scratch;
        ac_id_result r = ac_image_rewrite(v.image, change, p->image, &scratch);
        if (r != AC_ID_OK)
            rc = r == AC_ID_LIMIT ? ACCT_LIMIT : ACCT_CONFLICT;
    }
    if (!rc) {
        p->changed = (1u << AC_GROUP) | (1u << AC_GSHADOW);
        p->count = 1;
        rc = ac_api_config_pin(&v, p);
    }
    if (v.sources) {
        (void)ward_memzero(v.sources, sizeof(*v.sources));
        free(v.sources);
    }
    if (v.image) {
        ac_image_clear(v.image);
        free(v.image);
    }
    return rc;
}

/* No public snapshot or unconstrained plan is handed to this role.
 * Pin argv before the first callback. Matching epoch and sources are also
 * required at reservation and at the final store commit. */
acct_rc ac_api_member_plan(acct_domain *d, const acct_actor *a, const ac_change *request,
                           acct_id *issued, acct_plan **out)
{
    if (issued)
        *issued = (acct_id){0};
    if (out)
        *out = NULL;
    if (!issued || !out || !d || !a || !request || !request->name.data || !request->value.data ||
        request->name.size > AC_ID_NAME_MAX || request->value.size > AC_ID_NAME_MAX ||
        !ac_name_valid(request->name) || !ac_name_valid(request->value) || request->id ||
        request->primary || request->field)
        return ACCT_INVALID;
    if (request->kind != AC_GROUP_ADD_MEMBER && request->kind != AC_GROUP_REMOVE_MEMBER)
        return ACCT_DENIED;
    uint64_t mask = request->kind == AC_GROUP_ADD_MEMBER ? AC_API_MEMBER_ADD : AC_API_MEMBER_REMOVE;
    char group[AC_ID_NAME_MAX], member[AC_ID_NAME_MAX];
    ac_change change = *request;
    memcpy(group, change.name.data, change.name.size);
    memcpy(member, change.value.data, change.value.size);
    change.name.data = group;
    change.value.data = member;
    acct_actor who;
    acct_rc rc = ac_api_member_current(d, a, &who);
    if (rc)
        return rc;
    const ac_member_grant *g = &d->cfg.member;
    if (mask != who.allowed || who.now >= g->until || who.expires < g->until)
        return ACCT_DENIED;
    acct_plan *p = calloc(1, sizeof(*p));
    if (!p)
        return ACCT_LIMIT;
    p->domain = d;
    ++d->children;
    p->who = who;
    p->scope = (acct_scope){.mask = mask, .until = g->until, .request = g->request};
    rc = build(d, &change, p);
    acct_actor final;
    if (!rc)
        rc = ac_api_member_current(d, &who, &final);
    if (!rc && (final.now >= g->until || final.expires < g->until))
        rc = ACCT_DENIED;
    if (!rc)
        rc = ac_api_store_reserve(d->store, &final, &p->scope, &p->id);
    if (rc) {
        acct_plan_drop(&p);
        return rc;
    }
    p->who = final;
    *issued = p->id;
    *out = p;
    return ACCT_OK;
}
