#include "api_force.h"
#include "api_disk.h"
#include "api_state.h"
#include <string.h>

static int same(ac_span a, ac_span b)
{
    return a.size == b.size && !memcmp(a.data, b.data, a.size);
}

static int valid(const ac_force_policy *p)
{
    return p && p->domain && p->session && p->grant && p->service && p->minimum >= AC_FORCE_LOW &&
           p->minimum <= p->maximum && p->maximum <= AC_FORCE_HIGH &&
           p->reserved < (1u << AC_FORCE_WIDTH) && p->rows && p->rows <= AC_ROWS && p->probes &&
           p->probes <= AC_ROWS + 1;
}

int ac_api_force_allowed(const acct_domain *d, const acct_actor *a)
{
    const ac_force_policy *p = &d->cfg.system_force;
    /* The first sample precedes opening the private workspace. acct_open
     * checks the domain again once the guard has pinned its marker. */
    return a->role == ACCT_ADMIN && a->allowed == AC_API_SYSTEM_FORCE && valid(p) &&
           (!d->store || p->domain == d->store->key.id) && p->session == a->session &&
           p->service == a->service && p->grant == a->grant;
}

static ac_def_rc usable(const ac_force_policy *p, uint64_t gid)
{
    if (gid < p->minimum || gid > p->maximum)
        return AC_DEF_RANGE;
    return p->reserved & (1u << (gid - AC_FORCE_LOW)) ? AC_DEF_RESERVED : AC_DEF_OK;
}

/* The isolated executor accepts the groupadd naming subset only. */
static int ordinary(ac_span name)
{
    if (!name.data || !name.size || name.size > AC_ID_NAME_MAX || same(name, (ac_span){"root", 4}))
        return 0;
    int named = 0;
    for (size_t i = 0; i < name.size; ++i) {
        unsigned char c = (unsigned char)name.data[i];
        if (c >= '0' && c <= '9')
            continue;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || (i && c == '-') ||
              (i && c == '$' && i + 1 == name.size)))
            return 0;
        named = 1;
    }
    return named;
}

ac_def_rc ac_force_choose(const ac_force_policy *p, const ac_defaults *defs,
                          const ac_scratch *index, ac_span name, uint64_t requested, uint64_t *gid,
                          int *unchanged)
{
    if (!gid || !unchanged)
        return AC_DEF_ARGUMENT;
    *gid = 0;
    *unchanged = 0;
    if (!valid(p) || !defs || !index || index->used[AC_GROUP] > AC_ROWS || !ordinary(name))
        return AC_DEF_ARGUMENT;
    const ac_def_value *range = &defs->values[AC_DEF_SYS_GID_MIN];
    if (range[0].origin != AC_DEF_LOGIN || range[1].origin != AC_DEF_LOGIN ||
        range[0].value != p->minimum || range[1].value != p->maximum ||
        !ac_defaults_consistent(defs))
        return AC_DEF_CONFLICT;
    if (requested != UINT64_MAX) {
        ac_def_rc rc = usable(p, requested);
        if (rc)
            return rc;
    }
    uint64_t first = UINT64_MAX;
    for (size_t i = 0; i < index->used[AC_GROUP]; ++i) {
        const ac_ref *group = &index->rows[AC_GROUP][i];
        if (same(name, group->name)) {
            ac_def_rc rc = usable(p, group->id);
            if (rc)
                return rc;
            *gid = group->id;
            *unchanged = 1;
            return AC_DEF_OK;
        }
        if (group->id >= p->minimum && group->id <= p->maximum && group->id < first)
            first = group->id;
    }
    uint32_t excluded[AC_FORCE_WIDTH];
    ac_alloc_request rule = {.table = AC_GROUP,
                             .system = 1,
                             .mode = AC_ALLOC_NEXT,
                             .reserved = excluded,
                             .id_ceiling = p->maximum,
                             .row_limit = p->rows,
                             .probe_limit = p->probes};
    for (unsigned i = 0; i < AC_FORCE_WIDTH; ++i)
        if (p->reserved & (1u << i))
            excluded[rule.reserved_count++] = AC_FORCE_LOW + i;
    uint32_t selected = 0;
    if (requested != UINT64_MAX) {
        rule.mode = AC_ALLOC_EXACT;
        rule.candidate = (uint32_t)requested;
        ac_def_rc rc = ac_defaults_allocate(defs, index, &rule, &selected);
        if (rc != AC_DEF_IN_USE) {
            if (!rc)
                *gid = selected;
            return rc;
        }
        /* A reserved or out-of-range explicit GID never triggers a retry.
         * An occupied one already consumed a probe. */
        if (rule.probe_limit <= 1)
            return AC_DEF_LIMIT;
        --rule.probe_limit;
        rule.mode = AC_ALLOC_NEXT;
        rule.candidate = 0;
    }
    if (first != UINT64_MAX && first > p->minimum) {
        rule.mode = AC_ALLOC_HINT;
        rule.candidate = (uint32_t)(first - 1);
    }
    ac_def_rc rc = ac_defaults_allocate(defs, index, &rule, &selected);
    if (!rc)
        *gid = selected;
    return rc;
}

acct_rc ac_api_force_check(const acct_view *v, const acct_intent *in, uint64_t requested)
{
    if (v->scope.mask != AC_API_SYSTEM_FORCE || !ac_api_force_allowed(v->domain, &v->who) ||
        !v->sources || !in->count || in->count > 2 || in->changes[0].kind != AC_GROUP_CREATE)
        return ACCT_DENIED;
    ac_span name = in->changes[0].name;
    if (!ordinary(name) ||
        (in->count == 2 && (in->changes[1].kind != AC_GROUP_MEMBERS || !in->changes[1].name.data ||
                            !same(name, in->changes[1].name))))
        return ACCT_DENIED;
    ac_defaults defs;
    ac_span login = {v->sources->login.text, v->sources->login.size};
    if (ac_defaults_parse(login, v->sources->generation, &defs, NULL))
        return ACCT_FORMAT;
    ac_scratch index;
    acct_rc rc = ac_api_read_index(v, &index);
    if (rc)
        return rc;
    uint64_t gid;
    int unchanged;
    ac_def_rc picked = ac_force_choose(&v->domain->cfg.system_force, &defs, &index, name, requested,
                                       &gid, &unchanged);
    if (picked || unchanged || gid != in->changes[0].id)
        return ACCT_DENIED;
    return ACCT_OK;
}

/* A same-name success does not reserve a write. Recheck both sources
 * under one lock, with the authorization provider outside the lock. */
acct_rc ac_api_force_noop(const acct_view *v)
{
    acct_rc rc = ac_api_view_current(v);
    if (rc)
        return rc;
    if (!ac_api_force_allowed(v->domain, &v->who) || !v->sources || v->scope.mask)
        return ACCT_DENIED;
    ac_api_store *s = v->domain->store;
    rc = ad_enter(s, 0);
    if (rc)
        return rc;
    rc = ad_load(s, 0);
    if (!rc && (s->active.ids.version.epoch != v->summary.epoch ||
                !ad_sources_current(s->dir, v->sources)))
        rc = ACCT_CONFLICT;
    return ad_leave(s, rc);
}
