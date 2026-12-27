#include "dispatch.h"
#include "usage.h"
#include "domain_internal.h"
#include "ward_common.h"

#include <stdlib.h>
#include <string.h>

_Static_assert(AC_EDIT_BOUND < 32, "one mask bit per edit");
_Static_assert(AC_TOOL_BOUND < 32, "one mask bit per tool");
_Static_assert(AC_TOOL_PWCK > AC_TOOL_GPASSWD && AC_TOOL_PWCK < 32,
               "first non-editing tool must be inside the mask");

/* Freeze only accepted fields before invoking the monitor or a callback.
 * Unsupported options cannot introduce credentials into the working copy. */
static acct_rc pin(ac_cmd_request *r, const ac_cmd_binding *binding, const ac_cmd_list *list,
                   ward_block_t *storage)
{
    if (!r->target.size)
        return ACCT_OK;
    size_t n = r->target.size;
    if (binding->base)
        n += r->target.size + 1; /* name is bounded to AC_ID_NAME_MAX */
    for (size_t i = 0; i < r->count; ++i) {
        if (r->changes[i].value.size > AC_LINE_BYTES - n)
            return ACCT_LIMIT;
        n += r->changes[i].value.size;
    }
    char *data = malloc(n);
    if (!data)
        return ACCT_LIMIT;
    *storage = (ward_block_t){.data = data, .capacity = n};
    memcpy(data, r->target.data, r->target.size);
    r->target.data = data;
    data += r->target.size;
    for (size_t i = 0; i < r->count; ++i) {
        ac_change *c = &r->changes[i];
        c->name = r->target;
        if (list->count && (c->kind == AC_GROUP_MEMBERS || c->kind == AC_GROUP_APPEND_MEMBERS)) {
            /* One accepted list. Dropping fields cannot enlarge the
             * original byte span. Copy before any caller callbacks. */
            char *first = data;
            for (size_t j = 0; j < list->count; ++j) {
                if (j)
                    *data++ = ',';
                memcpy(data, list->items[j].data, list->items[j].size);
                data += list->items[j].size;
            }
            c->value = (ac_span){first, (size_t)(data - first)};
        } else if (c->value.size) {
            memcpy(data, c->value.data, c->value.size);
            c->value.data = data;
            data += c->value.size;
            if (binding->base && c->kind == AC_USER_HOME) {
                *data++ = '/';
                memcpy(data, r->target.data, r->target.size);
                data += r->target.size;
                c->value.size += 1 + r->target.size;
            }
        } else {
            c->value.data = NULL;
        }
    }
    return ACCT_OK;
}

static void unpin(ward_block_t *storage)
{
    if (storage->data && ward_free_zero(storage) != WARD_OK) {
        volatile unsigned char *p = storage->data;
        for (size_t i = 0; i < storage->capacity; ++i)
            p[i] = 0;
        free(storage->data);
    }
}

static int valid_masks(const ac_dispatch_profile *p)
{
    uint32_t known = (UINT32_C(1) << AC_EDIT_BOUND) - 2u;
    uint32_t tools = (UINT32_C(1) << AC_TOOL_PWCK) - 1u;
    uint32_t sorts = (UINT32_C(1) << AC_TOOL_PWCK) | (UINT32_C(1) << AC_TOOL_GRPCK);
    if ((p->sort_tools & sorts) != p->sort_tools)
        return 0;
    return !(p->edit_tools & ~tools) && !((p->edit_mask | p->side_effect_mask) & ~known);
}

static acct_rc allow_edits(const ac_dispatch_profile *p, const ac_cmd_request *r)
{
    if (r->sort) {
        if ((r->tool != AC_TOOL_PWCK && r->tool != AC_TOOL_GRPCK) || r->count)
            return ACCT_INVALID;
        return p->deliver && (p->sort_tools & (UINT32_C(1) << r->tool)) ? ACCT_OK
                                                                        : ACCT_UNSUPPORTED;
    }
    if (!r->count || r->count > ACCT_BATCH_MAX || (unsigned)r->tool >= AC_TOOL_PWCK)
        return ACCT_INVALID;
    if (!p->deliver || !(p->edit_tools & (UINT32_C(1) << (unsigned)r->tool)))
        return ACCT_UNSUPPORTED;
    for (size_t i = 0; i < r->count; ++i) {
        if (r->changes[i].kind <= AC_CHANGE_NONE || r->changes[i].kind >= AC_EDIT_BOUND)
            return ACCT_INVALID;
        uint32_t bit = UINT32_C(1) << (unsigned)r->changes[i].kind;
        if (!(p->edit_mask & bit) || (p->side_effect_mask & bit))
            return ACCT_UNSUPPORTED;
    }
    return ACCT_OK;
}

static int terminal(const ac_tx_result *r)
{
    return r->outcome == AC_TX_NEW || r->outcome == AC_TX_OLD;
}

acct_rc ac_dispatch_lookup(const ac_dispatch_profile *p, acct_id id, ac_dispatch_result *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_dispatch_result){0};
    if (!p || !p->domain || !id.number.number || !id.request)
        return ACCT_INVALID;
    ac_tx_result result = {0};
    acct_rc rc = acct_lookup_edit(p->domain, id, &result, &out->unchanged);
    if (rc)
        return rc;
    out->kind = AC_CMD_EDIT;
    out->id = id;
    out->receipt = result;
    return terminal(&result) ? ACCT_OK : ACCT_UNKNOWN;
}

int ac_dispatch_group_exit(const ac_dispatch_result *out)
{
    if (!out)
        return -1;
    if (out->group_error == AC_GERR_USAGE)
        return !out->id.request && out->kind == AC_CMD_NONE ? 2 : -1;
    if (out->kind != AC_CMD_EDIT || !out->id.request || out->id.scope != ACCT_GROUPS ||
        out->receipt.outcome != AC_TX_OLD || out->unchanged || !out->cause)
        return -1;
    switch (out->group_error) {
    case AC_GERR_GID_TAKEN:
    case AC_GERR_GID_EXHAUSTED:
        return 4;
    case AC_GERR_MISSING_GROUP:
        return 6;
    case AC_GERR_PRIMARY:
        return 8;
    case AC_GERR_NAME_TAKEN:
        return 9;
    case AC_GERR_MISSING_MEMBER:
        return 10;
    default:
        return -1;
    }
}

typedef struct {
    const acct_view *view;
    ac_group_error error;
    int prepared;
} group_failure;

/* A failed apply may already have committed. Never issue another operation.
 * Cancel only a reservation known to be unused, under the original binding. */
static acct_rc reconcile(acct_domain *d, int attempted, acct_rc cause, ac_dispatch_result *out,
                         const group_failure *failure)
{
    out->cause = cause;
    ac_tx_result result = {0};
    acct_rc rc = acct_lookup(d, out->id, &result);
    if (!rc && result.outcome == AC_TX_RESERVED &&
        (!attempted || cause == ACCT_CONFLICT || cause == ACCT_LIMIT || cause == ACCT_DENIED)) {
        if (failure && failure->error) {
            int confirmed = 0;
            rc = acct_cancel_group_edit(failure->view, failure->prepared, &result, &confirmed);
            if (!rc && confirmed)
                out->group_error = failure->error;
        } else
            rc = acct_cancel_op(d, out->id, &result);
        if (rc)
            rc = acct_lookup(d, out->id, &result);
    }
    if (rc)
        return ACCT_UNKNOWN;
    out->receipt = result;
    if (!terminal(&result))
        return ACCT_UNKNOWN;
    if (result.outcome == AC_TX_NEW)
        return attempted ? ACCT_OK : ACCT_CONFLICT;
    return cause ? cause : ACCT_CONFLICT;
}

static ac_span number_text(uint64_t n, char storage[20])
{
    size_t at = 20;
    do {
        storage[--at] = (char)('0' + n % 10);
        n /= 10;
    } while (n);
    return (ac_span){storage + at, 20 - at};
}

static acct_rc resolve_group(const ac_scratch *index, const ac_cmd_binding *binding,
                             const ac_creation_policy *cfg, uint32_t default_group, uint64_t *gid)
{
    if (binding->default_group && !default_group)
        return ACCT_UNSUPPORTED;
    uint64_t wanted = binding->default_group ? default_group : *gid;
    if (!binding->length) {
        char digits[20];
        ac_span token = number_text(wanted, digits);
        for (size_t i = 0; i < index->used[AC_GROUP]; ++i) {
            const ac_ref *ref = &index->rows[AC_GROUP][i];
            if (ref->name.size == token.size && !memcmp(ref->name.data, token.data, token.size) &&
                ref->id != wanted)
                return ACCT_CONFLICT;
        }
    }
    for (size_t i = 0; i < index->used[AC_GROUP]; ++i) {
        const ac_ref *ref = &index->rows[AC_GROUP][i];
        if (binding->length ? (binding->length == ref->name.size &&
                               !memcmp(binding->group, ref->name.data, binding->length))
                            : ref->id == wanted) {
            if (ref->id > cfg->ceiling)
                return ACCT_LIMIT;
            *gid = ref->id;
            return ACCT_OK;
        }
    }
    return ACCT_NOT_FOUND;
}

/* In the observed groupadd -r profile the first choice precedes the
 * lowest in-range group. With no such predecessor start at the upper
 * bound. The allocator still enforces exclusions and the probe budget. */
static ac_def_rc propose(const ac_defaults *defs, const ac_scratch *index, ac_alloc_request spec,
                         int groupadd, uint32_t *id)
{
    if (groupadd && spec.system && spec.mode == AC_ALLOC_NEXT) {
        uint64_t lo = defs->values[AC_DEF_SYS_GID_MIN].value;
        uint64_t hi = defs->values[AC_DEF_SYS_GID_MAX].value;
        uint64_t first = UINT64_MAX;
        for (size_t i = 0; i < index->used[AC_GROUP]; ++i) {
            uint64_t gid = index->rows[AC_GROUP][i].id;
            if (gid >= lo && gid <= hi && gid < first)
                first = gid;
        }
        if (first != UINT64_MAX && first > lo) {
            spec.mode = AC_ALLOC_HINT;
            spec.candidate = (uint32_t)(first - 1);
        }
    }
    return ac_defaults_allocate(defs, index, &spec, id);
}

static acct_rc allocate_id(const ac_creation_policy *cfg, const ac_scratch *index,
                           const ac_cmd_binding *binding, ac_change *change, int groupadd,
                           ac_group_error *error)
{
    int user = change->kind == AC_USER_CREATE;
    ac_alloc_request spec = {.table = user ? AC_PASSWD : AC_GROUP,
                             .system = (unsigned)binding->system,
                             .mode = binding->next ? AC_ALLOC_NEXT : AC_ALLOC_EXACT,
                             .candidate = binding->next ? 0 : (uint32_t)change->id,
                             .reserved = user ? cfg->uids : cfg->gids,
                             .reserved_count = user ? cfg->uid_count : cfg->gid_count,
                             .id_ceiling = cfg->ceiling,
                             .row_limit = cfg->row_limit,
                             .probe_limit = cfg->probe_limit};
    uint32_t id;
    ac_def_rc status = propose(&cfg->login, index, spec, groupadd, &id);
    /* Only a collision with a live group cancels the explicit choice.
     * An excluded ID or exhausted budget must not open another range. */
    if (status == AC_DEF_IN_USE && binding->group_force && spec.mode == AC_ALLOC_EXACT) {
        if (spec.probe_limit <= 1)
            return ACCT_LIMIT;
        --spec.probe_limit;
        spec.mode = AC_ALLOC_NEXT;
        spec.candidate = 0;
        status = propose(&cfg->login, index, spec, groupadd, &id);
    }
    switch (status) {
    case AC_DEF_OK:
        change->id = id;
        return ACCT_OK;
    case AC_DEF_IN_USE:
        if (groupadd)
            *error = AC_GERR_GID_TAKEN;
        return ACCT_CONFLICT;
    case AC_DEF_RESERVED:
        return ACCT_CONFLICT;
    case AC_DEF_EXHAUSTED:
        if (groupadd)
            *error = AC_GERR_GID_EXHAUSTED;
        return ACCT_LIMIT;
    case AC_DEF_LIMIT:
        return ACCT_LIMIT;
    case AC_DEF_RANGE:
        return ACCT_DENIED;
    default:
        return ACCT_UNSUPPORTED;
    }
}

static int named(const ac_ref *ref, ac_span target)
{
    return ref->name.size == target.size && !memcmp(ref->name.data, target.data, target.size);
}

/* A help spelling consumed by -U is an invalid login spelling. Diagnose
 * the specific absent member only after applying the same grant, masks,
 * target protections and epoch checks as an ordinary group write. This
 * path cannot prepare or publish an edit. */
static acct_rc probe_missing(const ac_scratch *index, const ac_change *change,
                             ac_group_error *error)
{
    const ac_ref *target = NULL;
    for (size_t i = 0; i < index->used[AC_GROUP]; i++) {
        const ac_ref *row = &index->rows[AC_GROUP][i];
        if (!named(row, change->name))
            continue;
        if (target)
            return ACCT_CONFLICT;
        target = row;
    }
    if (!target) {
        *error = AC_GERR_MISSING_GROUP;
        return ACCT_NOT_FOUND;
    }
    if (!target->id || named(target, (ac_span){"root", 4}))
        return ACCT_DENIED;
    for (size_t i = 0; i < index->used[AC_PASSWD]; i++) {
        const ac_ref *user = &index->rows[AC_PASSWD][i];
        if (named(user, change->value))
            return ACCT_CONFLICT;
        if (change->kind == AC_GROUP_MEMBERS && !user->id &&
            (target->member_bits & (UINT64_C(1) << i)))
            return ACCT_DENIED;
    }
    *error = AC_GERR_MISSING_MEMBER;
    return ACCT_NOT_FOUND;
}

acct_rc ac_dispatch_group_member_probe(const ac_dispatch_profile *profile, ac_span target,
                                       ac_span member, int append, uint64_t request, uint64_t until,
                                       ac_dispatch_result *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_dispatch_result){0};
    if (!profile || !profile->domain || !request || !until || !valid_masks(profile) ||
        !member.data || !ac_cmd_group_target(target) || (unsigned)append > 1 ||
        !((member.size == 2 && !memcmp(member.data, "-h", 2)) ||
          (!append && member.size == 6 && !memcmp(member.data, "--help", 6))))
        return ACCT_INVALID;
    if (!profile->creation || !profile->creation->grant)
        return ACCT_DENIED;
    const ac_dispatch_profile p = *profile;
    uint64_t grant = p.creation->grant;
    ac_cmd_request r = {.kind = AC_CMD_EDIT,
                        .tool = AC_TOOL_GROUPMOD,
                        .scope = ACCT_GROUPS,
                        .target = target,
                        .count = 1,
                        .changes = {{.kind = append ? AC_GROUP_APPEND_MEMBERS : AC_GROUP_MEMBERS,
                                     .value = member}}};
    acct_rc rc = allow_edits(&p, &r);
    if (rc)
        return rc;
    ward_block_t storage = {0};
    rc = pin(&r, &(ac_cmd_binding){0}, &(ac_cmd_list){0}, &storage);
    if (rc)
        return rc;
    acct_id id;
    rc = acct_issue_op(p.domain, request, ACCT_GROUPS, until, &id);
    if (!rc) {
        out->kind = AC_CMD_EDIT;
        out->id = id;
        rc = p.deliver(p.context, id);
        acct_view *view = NULL;
        if (!rc)
            rc = acct_snapshot(p.domain, &id, &view);
        group_failure failure = {.view = view};
        ac_scratch index = {0};
        if (!rc)
            rc = acct_write_index(view, grant, &index);
        if (!rc)
            rc = probe_missing(&index, &r.changes[0], &failure.error);
        (void)ward_memzero(&index, sizeof(index));
        rc = reconcile(p.domain, 0, rc, out, &failure);
        acct_view_drop(&view);
    }
    unpin(&storage);
    return rc;
}

/* Only a unique, otherwise unused matching primary group is eligible.
 * A split group, unrelated primary, other administrator or member survives. */
static acct_rc private_group_drop(const ac_dispatch_profile *p, const ac_scratch *index,
                                  ac_cmd_request *r)
{
    size_t pos = 0;
    while (pos < index->used[AC_PASSWD] && !named(&index->rows[AC_PASSWD][pos], r->target))
        ++pos;
    if (pos == index->used[AC_PASSWD])
        return ACCT_NOT_FOUND;
    uint64_t gid = index->rows[AC_PASSWD][pos].primary;
    uint64_t own = UINT64_C(1) << pos;
    for (size_t i = 0; i < index->used[AC_PASSWD]; ++i)
        if (i != pos && index->rows[AC_PASSWD][i].primary == gid)
            return ACCT_OK;
    size_t matches = 0;
    for (size_t i = 0; i < index->used[AC_GROUP]; ++i) {
        const ac_ref *group = &index->rows[AC_GROUP][i];
        if (group->id == gid && named(group, r->target)) {
            if ((group->member_bits | own) != own)
                return ACCT_OK;
            ++matches;
        }
    }
    if (matches != 1 || !gid)
        return ACCT_OK;
    for (size_t i = 0; i < index->used[AC_GSHADOW]; ++i) {
        const ac_ref *group = &index->rows[AC_GSHADOW][i];
        if (named(group, r->target) && (group->admin_bits | own) != own)
            return ACCT_OK;
    }
    if (!(p->edit_tools & (UINT32_C(1) << AC_TOOL_GROUPDEL)))
        return ACCT_UNSUPPORTED;
    r->changes[r->count++] = (ac_change){.kind = AC_GROUP_DROP, .name = r->target};
    return allow_edits(p, r);
}

typedef struct {
    char file[AC_LINE_BYTES], home[AC_LINE_BYTES], groups[AC_LINE_BYTES];
} ac_create_buffer;

static int specified(const ac_cmd_request *r, ac_change_kind kind, unsigned field)
{
    for (size_t i = 0; i < r->count; ++i)
        if (r->changes[i].kind == kind && r->changes[i].field == field)
            return 1;
    return 0;
}

static const ac_def_value *group_limits(const ac_creation_policy *cfg, const ac_cmd_binding *b)
{
    return &cfg->login.values[b->system ? AC_DEF_SYS_GID_MIN : AC_DEF_GID_MIN];
}

static acct_rc managed_gid(const ac_creation_policy *cfg, const ac_cmd_binding *b, uint64_t gid)
{
    const ac_def_value *limits = group_limits(cfg, b);
    if (!gid || gid < limits[0].value || gid > limits[1].value)
        return ACCT_DENIED;
    for (size_t i = 0; i < cfg->gid_count; ++i)
        if (cfg->gids[i] == gid)
            return ACCT_CONFLICT;
    return ACCT_OK;
}

static acct_rc narrow_range(ac_creation_policy *cfg, const ac_cmd_binding *b,
                            const ac_cmd_request *r)
{
    if (!b->range_min && !b->range_max)
        return ACCT_OK;
    if (cfg->allow_narrow != 1)
        return ACCT_DENIED;
    ac_def_key first = r->tool == AC_TOOL_USERADD ? AC_DEF_UID_MIN : AC_DEF_GID_MIN;
    ac_def_value *range = &cfg->login.values[first];
    if (range[0].origin != AC_DEF_LOGIN || range[1].origin != AC_DEF_LOGIN)
        return ACCT_UNSUPPORTED;
    uint64_t lo = range[0].value, hi = range[1].value;
    if (!lo || lo > hi || hi >= UINT32_MAX || hi > cfg->ceiling)
        return ACCT_DENIED;
    uint64_t min = b->range_min ? b->range_min : lo;
    uint64_t max = b->range_max ? b->range_max : hi;
    if (min < lo || max > hi || min > max)
        return ACCT_DENIED;
    if (!b->next && (r->changes[0].id < min || r->changes[0].id > max))
        return ACCT_DENIED;
    if (b->range_min)
        range[0] = (ac_def_value){min, 0, AC_DEF_COMMAND};
    if (b->range_max)
        range[1] = (ac_def_value){max, 0, AC_DEF_COMMAND};
    return ACCT_OK;
}

/* Work exclusively on the per-call copy. Retain the original profile and
 * the independent range used for an implicit group. */
static acct_rc creation_options(ac_creation_policy *cfg, const ac_cmd_binding *b,
                                const ac_cmd_request *r)
{
    if (b->group_force) {
        unsigned allowed = b->system ? cfg->allow_system_group_force : cfg->allow_group_force;
        if (allowed != 1)
            return ACCT_DENIED;
        const ac_def_value *limits = group_limits(cfg, b);
        if (limits[0].origin != AC_DEF_LOGIN || limits[1].origin != AC_DEF_LOGIN ||
            !cfg->row_limit || !cfg->probe_limit)
            return ACCT_UNSUPPORTED;
        if (!limits[0].value || limits[0].value > limits[1].value ||
            limits[1].value >= UINT32_MAX || limits[1].value > cfg->ceiling ||
            cfg->gid_count > AC_ROWS || !ac_defaults_consistent(&cfg->login))
            return ACCT_DENIED;
    }
    if (b->no_log_init) {
        if (cfg->allow_no_log_init != 1)
            return ACCT_DENIED;
        if (!cfg->user_source)
            return ACCT_UNSUPPORTED;
    }
    /* Never expose a reserved-ID conflict until both permissions and
     * the effective range have been checked on the private copy. */
    acct_rc rc = narrow_range(cfg, b, r);
    if (rc || !b->group_force || b->next)
        return rc;
    return managed_gid(cfg, b, r->changes[0].id);
}

/* Check facts available without a view before allocating an operation
 * number. File-derived and membership-dependent edits are checked again
 * once the owner and all implicit effects can be resolved. */
static acct_rc creation_inputs(const ac_dispatch_profile *p, const ac_cmd_binding *b,
                               const ac_cmd_request *r, int creating_home)
{
    const ac_creation_policy *cfg = p->creation;
    if (!cfg)
        return ACCT_OK;
    int creating = r->tool == AC_TOOL_USERADD;
    if (!creating && r->tool != AC_TOOL_GROUPADD && r->tool != AC_TOOL_USERDEL &&
        !specified(r, AC_USER_PRIMARY, 0))
        return ACCT_OK;
    if (!cfg->login.source)
        return ACCT_UNSUPPORTED;
    if (!cfg->grant)
        return ACCT_DENIED;
    if (!creating)
        return ACCT_OK;
    if (cfg->mail_default > AC_UD_MAIL_YES)
        return ACCT_INVALID;
    if (!creating_home && !b->no_home && !b->system && cfg->login.values[AC_DEF_CREATE_HOME].value)
        return ACCT_UNSUPPORTED;
    uint32_t required = 0;
    if (b->own_group)
        required |= UINT32_C(1) << AC_GROUP_CREATE;
    if (!b->system) {
        required |= UINT32_C(1) << AC_USER_AGE;
        for (unsigned i = 0; i < 3; ++i) {
            ac_def_value val = cfg->login.values[AC_DEF_PASS_MIN + i];
            if (!val.origin || val.value > INT64_MAX)
                return ACCT_INVALID;
        }
    }
    if (cfg->user_source)
        required |= UINT32_C(1) << AC_USER_HOME;
    return (p->edit_mask & required) == required && !(p->side_effect_mask & required)
               ? ACCT_OK
               : ACCT_UNSUPPORTED;
}

acct_rc ac_dispatch_permitted(const ac_dispatch_profile *p, const ac_cmd_request *r,
                              const ac_cmd_binding *b)
{
    if (!valid_masks(p))
        return ACCT_INVALID;
    if (r->kind != AC_CMD_EDIT)
        return ACCT_OK;
    acct_rc rc = allow_edits(p, r);
    if (!rc)
        rc = creation_inputs(p, b, r, 0);
    if (!rc && p->creation && (r->tool == AC_TOOL_USERADD || r->tool == AC_TOOL_GROUPADD)) {
        ac_creation_policy policy = *p->creation;
        rc = creation_options(&policy, b, r);
    }
    return rc;
}

/* Expand defaults only on the same pinned group index used for allocation.
 * Configuration is below explicit options and never grants write access. */
static acct_rc user_values(const ac_creation_policy *cfg, const ac_scratch *index,
                           const ac_cmd_binding *binding, ac_cmd_request *r,
                           ac_create_buffer *buffer, uint32_t *default_group)
{
    ac_user_source source = {.file = {buffer->file, cfg->file.size},
                             .source = cfg->user_source,
                             .login = &cfg->login,
                             .index = index,
                             .mail_default = (ac_user_mail)cfg->mail_default};
    ac_user_defaults values;
    ac_def_rc status = ac_user_defaults_read(&source, &values, NULL);
    if (status == AC_DEF_ARGUMENT)
        return ACCT_INVALID;
    if (status == AC_DEF_CONFLICT || status == AC_DEF_DUPLICATE)
        return ACCT_CONFLICT;
    if (status == AC_DEF_MISSING || status == AC_DEF_UNSUPPORTED)
        return ACCT_UNSUPPORTED;
    if (status)
        return status == AC_DEF_LIMIT ? ACCT_LIMIT : ACCT_FORMAT;
    if ((values.log_init && !binding->no_log_init) || values.create_mail)
        return ACCT_UNSUPPORTED;
    /* A zero primary GID must always be an explicit selection. */
    if (binding->default_group && !binding->own_group && !values.group)
        return ACCT_DENIED;
    *default_group = values.group;
    if (r->count > ACCT_BATCH_MAX - 5)
        return ACCT_LIMIT;
    if (!specified(r, AC_USER_HOME, 0)) {
        ac_span base = values.values[AC_UD_HOME];
        if (base.size >= sizeof(buffer->home) - r->target.size)
            return ACCT_LIMIT;
        memcpy(buffer->home, base.data, base.size);
        buffer->home[base.size] = '/';
        memcpy(buffer->home + base.size + 1, r->target.data, r->target.size);
        r->changes[r->count++] =
            (ac_change){.kind = AC_USER_HOME,
                        .name = r->target,
                        .value = {buffer->home, base.size + 1 + r->target.size}};
    }
    ac_span shell = values.values[AC_UD_SHELL];
    if (shell.size && !specified(r, AC_USER_SHELL, 0))
        r->changes[r->count++] =
            (ac_change){.kind = AC_USER_SHELL, .name = r->target, .value = shell};
    if (values.group_count && !specified(r, AC_USER_GROUPS, 0)) {
        size_t written = 0;
        for (size_t i = 0; i < values.group_count; ++i) {
            size_t k = 0;
            while (k < index->used[AC_GROUP] && index->rows[AC_GROUP][k].id != values.groups[i])
                ++k;
            if (k == index->used[AC_GROUP])
                return ACCT_CONFLICT;
            ac_span name = index->rows[AC_GROUP][k].name;
            for (size_t j = k + 1; j < index->used[AC_GROUP]; ++j) {
                const ac_ref *row = &index->rows[AC_GROUP][j];
                if (row->id == values.groups[i] && !named(row, name))
                    return ACCT_CONFLICT;
            }
            if (name.size + (i != 0) > sizeof(buffer->groups) - written)
                return ACCT_LIMIT;
            if (i)
                buffer->groups[written++] = ',';
            memcpy(buffer->groups + written, name.data, name.size);
            written += name.size;
        }
        r->changes[r->count++] = (ac_change){
            .kind = AC_USER_GROUPS, .name = r->target, .value = {buffer->groups, written}};
    }
    if (binding->system)
        return ACCT_OK;
    if (values.inactive >= 0 && !specified(r, AC_USER_AGE, 7))
        r->changes[r->count++] = (ac_change){.kind = AC_USER_AGE,
                                             .name = r->target,
                                             .field = 7,
                                             .value = values.values[AC_UD_INACTIVE]};
    if (values.values[AC_UD_EXPIRE].size && !specified(r, AC_USER_AGE, 8))
        return ac_cmd_add_expiry(r, values.values[AC_UD_EXPIRE]);
    return ACCT_OK;
}

/* Common allocation after capturing a verified, grant-bound group index. */
static acct_rc provision_index(const ac_dispatch_profile *p, const ac_scratch *index,
                               const ac_cmd_binding *binding, ac_cmd_request *r, char ages[3][20],
                               ac_create_buffer *buffer, ac_group_error *error)
{
    const ac_creation_policy *cfg = p->creation;
    int user = r->tool == AC_TOOL_USERADD;
    int removing = r->tool == AC_TOOL_USERDEL;
    acct_rc rc = ACCT_OK;
    uint32_t default_group = cfg->default_group;
    if (!rc && user && buffer)
        rc = user_values(cfg, index, binding, r, buffer, &default_group);
    for (size_t i = 0; !rc && i < r->count; ++i) {
        ac_change *c = &r->changes[i];
        if (c->kind == AC_USER_CREATE || c->kind == AC_GROUP_CREATE)
            rc = allocate_id(cfg, index, binding, c, r->tool == AC_TOOL_GROUPADD, error);
        if (!rc && !binding->own_group && (c->kind == AC_USER_CREATE || c->kind == AC_USER_PRIMARY))
            rc = resolve_group(index, binding, cfg, default_group,
                               c->kind == AC_USER_CREATE ? &c->primary : &c->id);
    }
    if (!rc && removing && cfg->login.values[AC_DEF_USER_GROUPS].value)
        rc = private_group_drop(p, index, r);
    if (!rc && binding->own_group) {
        ac_cmd_binding automatic = {.next = 1, .system = binding->system};
        ac_change group = {.kind = AC_GROUP_CREATE, .name = r->target};
        rc = allocate_id(cfg, index, &automatic, &group, 0, error);
        if (!rc) {
            if (r->count == ACCT_BATCH_MAX || r->changes[0].kind != AC_USER_CREATE)
                rc = ACCT_LIMIT;
            else {
                r->changes[0].primary = group.id;
                memmove(r->changes + 1, r->changes, r->count * sizeof(ac_change));
                r->changes[0] = group;
                ++r->count;
            }
        }
    }
    if (rc || !user)
        return rc;
    if (binding->system)
        return allow_edits(p, r);
    if (r->count > ACCT_BATCH_MAX - 3)
        return ACCT_LIMIT;
    for (unsigned i = 0; i < 3; ++i) {
        ac_def_value value = cfg->login.values[AC_DEF_PASS_MIN + i];
        r->changes[r->count++] = (ac_change){.kind = AC_USER_AGE,
                                             .name = r->target,
                                             .field = 4 + i,
                                             .value = number_text(value.value, ages[i])};
    }
    return allow_edits(p, r);
}

/* All edits, including implicit ages, pass through the same operation and
 * change masks. The domain rejects stale epochs and grants during prepare
 * and apply, so no candidate can survive a competing creation. */
static acct_rc provision(const ac_dispatch_profile *p, const acct_view *v,
                         const ac_cmd_binding *binding, ac_cmd_request *r, char ages[3][20],
                         ac_create_buffer *buffer, ac_dispatch_result *out, ac_group_error *error)
{
    const ac_creation_policy *cfg = p->creation;
    int user = r->tool == AC_TOOL_USERADD;
    int primary = 0;
    for (size_t i = 0; i < r->count; ++i)
        if (r->changes[i].kind == AC_USER_PRIMARY)
            primary = 1;
    int removing = r->tool == AC_TOOL_USERDEL;
    if (!cfg || (!user && r->tool != AC_TOOL_GROUPADD && !primary && !removing))
        return ACCT_OK;
    ac_scratch index;
    acct_rc rc = acct_write_index(v, cfg->grant, &index);
    if (!rc && binding->group_force) {
        for (size_t i = 0; i < index.used[AC_GROUP]; ++i) {
            const ac_ref *row = &index.rows[AC_GROUP][i];
            if (!named(row, r->target))
                continue;
            rc = managed_gid(cfg, binding, row->id);
            if (!rc)
                rc = acct_group_unchanged(v, cfg->grant, r->target, (uint32_t)row->id,
                                          &out->receipt);
            (void)ward_memzero(&index, sizeof(index));
            out->unchanged = !rc;
            return rc;
        }
    }
    if (!rc)
        rc = provision_index(p, &index, binding, r, ages, buffer, error);
    (void)ward_memzero(&index, sizeof(index));
    return rc;
}

/* The trusted import has no general edit plan. Only an exact automatic
 * allocation, with no home or private-group effects, is projected here. */
acct_rc ac_dispatch_import_create(const ac_dispatch_profile *p, const ac_scratch *index,
                                  const ac_span *argv, size_t argc, const ac_image *src,
                                  ac_image *dest)
{
    if (!p || !p->creation || !index || !src || !dest || src == dest)
        return ACCT_INVALID;
    ac_cmd_request r;
    ac_cmd_binding b;
    acct_rc rc = ac_cmd_parse_bound(argv, argc, &r, &b);
    if (rc)
        return rc;
    int user = r.tool == AC_TOOL_USERADD;
    if ((!user && r.tool != AC_TOOL_GROUPADD) || r.count != 1 || !b.next || b.own_group ||
        b.group_force || b.system || b.range_min || b.range_max ||
        (user && (!b.no_home || !b.no_group || b.default_group || b.no_log_init)))
        return ACCT_UNSUPPORTED;
    rc = allow_edits(p, &r);
    if (!rc)
        rc = creation_inputs(p, &b, &r, 0);
    if (rc)
        return rc;
    ac_create_buffer *buffer = NULL;
    if (user) {
        const ac_creation_policy *cfg = p->creation;
        if (!cfg->user_source || cfg->default_group || !cfg->file.data ||
            cfg->file.size > AC_LINE_BYTES)
            return ACCT_INVALID;
        buffer = malloc(sizeof(*buffer));
        if (!buffer)
            return ACCT_LIMIT;
        memcpy(buffer->file, cfg->file.data, cfg->file.size);
    }
    char ages[3][20];
    ac_group_error ignored = AC_GERR_NONE;
    rc = provision_index(p, index, &b, &r, ages, buffer, &ignored);
    ac_image *tmp = !rc && r.count > 1 ? malloc(sizeof(*tmp)) : NULL;
    if (!rc && r.count > 1 && !tmp)
        rc = ACCT_LIMIT;
    const ac_image *current = src;
    ac_scratch scratch;
    for (size_t i = 0; !rc && i < r.count; ++i) {
        const ac_change *c = &r.changes[i];
        if (i && c->kind != AC_USER_AGE && c->kind != AC_USER_HOME && c->kind != AC_USER_SHELL) {
            rc = ACCT_UNSUPPORTED;
            break;
        }
        ac_image *next = (r.count - i) % 2 ? dest : tmp;
        ac_id_result status = ac_image_rewrite(current, c, next, &scratch);
        if (status)
            rc = status == AC_ID_LIMIT ? ACCT_LIMIT : ACCT_CONFLICT;
        current = next;
    }
    if (buffer) {
        (void)ward_memzero(buffer, sizeof(*buffer));
        free(buffer);
    }
    if (tmp) {
        ac_image_clear(tmp);
        free(tmp);
    }
    return rc;
}

static acct_rc edit(const ac_dispatch_profile *p, ac_cmd_request *r, const ac_cmd_binding *binding,
                    ac_create_buffer *buffer, uint64_t request, uint64_t until,
                    ac_dispatch_result *out, const ac_creation_hook *hook)
{
    if (!request || !until)
        return ACCT_INVALID;
    acct_id id = {0};
    acct_rc rc = acct_issue_op(p->domain, request, r->scope, until, &id);
    if (rc)
        return rc;
    out->kind = AC_CMD_EDIT;
    out->id = id;
    rc = p->deliver(p->context, id);
    acct_view *view = NULL;
    acct_plan *plan = NULL;
    if (!rc)
        rc = acct_snapshot(p->domain, &id, &view);
    char ages[3][20];
    group_failure failure = {.view = view};
    if (!rc)
        rc = provision(p, view, binding, r, ages, buffer, out, &failure.error);
    /* The archive path monitor supplies UTC day only for its non-home
     * user creation. Apply it in the same candidate and permission set. */
    char digits[20];
    if (!rc && hook && r->tool == AC_TOOL_USERADD && acct_selected_day(p->domain)) {
        if (r->count >= ACCT_BATCH_MAX || specified(r, AC_USER_AGE, 3))
            rc = ACCT_LIMIT;
        else {
            r->changes[r->count++] =
                (ac_change){.kind = AC_USER_AGE,
                            .name = r->target,
                            .field = 3,
                            .value = number_text(acct_selected_day(p->domain), digits)};
            rc = allow_edits(p, r);
        }
    }
    if (!rc && out->unchanged) {
        acct_view_drop(&view);
        return ACCT_OK;
    }
    if (!rc) {
        int group = r->tool == AC_TOOL_GROUPADD || r->tool == AC_TOOL_GROUPMOD ||
                    r->tool == AC_TOOL_GROUPDEL;
        failure.prepared = 1;
        rc = r->sort ? acct_prepare_sort(p->domain, view, &plan)
                     : acct_prepare_detail(p->domain, view, r->changes, r->count, &plan,
                                           group ? &failure.error : NULL);
    }
    if (rc) {
        acct_plan_drop(&plan);
        rc = reconcile(p->domain, 0, rc, out, &failure);
        acct_view_drop(&view);
        return rc;
    }
    acct_view_drop(&view);
    ac_tx_result result = {0};
    rc = acct_apply_checked(p->domain, &plan, &result, hook);
    if (!rc && result.outcome == AC_TX_NEW) {
        out->receipt = result;
        return ACCT_OK;
    }
    return reconcile(p->domain, 1, rc, out, NULL);
}

static acct_rc failure(const ac_dispatch_profile *p, const ac_cmd_request *r, const acct_view *v,
                       uint64_t request, uint64_t until, ac_fail_view *out, acct_id *issued)
{
    if (!p->failure)
        return ACCT_UNSUPPORTED;
    if (!acct_failure_route(p->domain, p->failure))
        return ACCT_DENIED;
    if (!request || !until)
        return ACCT_INVALID;
    acct_rc rc = acct_admin_check(v);
    if (rc)
        return rc;
    acct_summary s;
    rc = acct_status(v, &s);
    if (rc)
        return rc;
    uint32_t uid, primary;
    rc = acct_find(v, r->target, &uid, &primary);
    if (rc)
        return rc;
    ac_dispatch_failure call = {r->kind, r->target, uid, s.epoch, request, until, issued};
    return p->failure(p->context, v, &call, out);
}

static acct_rc inspect(const ac_dispatch_profile *p, const ac_cmd_request *r, uint64_t request,
                       uint64_t until, ac_dispatch_result *out)
{
    acct_view *view = NULL;
    acct_rc rc = acct_snapshot(p->domain, NULL, &view);
    if (rc)
        return rc;
    ac_dispatch_result local = {.kind = r->kind};
    switch (r->kind) {
    case AC_CMD_CHECK_USERS:
    case AC_CMD_CHECK_GROUPS:
        local.quiet = r->quiet;
        /* Snapshot capture already verifies every table and the checkpoint. */
        rc = acct_admin_check(view);
        if (!rc)
            rc = acct_status(view, &local.summary);
        break;
    case AC_CMD_LIST_AGE:
        rc = acct_age_summary(view, r->target, local.days);
        local.iso8601 = r->iso8601;
        if (!rc)
            rc = ac_age_display(local.days, local.iso8601, local.age_text, sizeof(local.age_text),
                                &local.age_size);
        break;
    case AC_CMD_QUERY_FAILURE:
    case AC_CMD_RESET_FAILURE:
        rc = failure(p, r, view, request, until, &local.failure, &local.id);
        if (r->kind == AC_CMD_RESET_FAILURE)
            local.failure = (ac_fail_view){0};
        break;
    default:
        rc = ACCT_UNSUPPORTED;
    }
    acct_view_drop(&view);
    if (!rc || (r->kind == AC_CMD_RESET_FAILURE && local.id.scope == ACCT_FAILURES))
        *out = local;
    return rc;
}

acct_rc ac_dispatch_run(const ac_dispatch_profile *profile, const ac_span *argv, size_t argc,
                        uint64_t request, uint64_t until, ac_dispatch_result *out)
{
    return ac_dispatch_checked(profile, argv, argc, request, until, out, NULL);
}

acct_rc ac_dispatch_checked(const ac_dispatch_profile *profile, const ac_span *argv, size_t argc,
                            uint64_t request, uint64_t until, ac_dispatch_result *out,
                            const ac_creation_hook *hook)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_dispatch_result){0};
    acct_rc usage = ac_usage(argv, argc, &out->help);
    if (usage != ACCT_NOT_FOUND) {
        if (!usage)
            out->kind = AC_CMD_HELP;
        return usage;
    }
    if (!profile || !profile->domain)
        return ACCT_INVALID;
    ac_dispatch_profile p = *profile;
    ac_creation_policy pinned = {0};
    if (p.creation) {
        pinned = *p.creation;
        p.creation = &pinned;
    }
    if (!valid_masks(&p))
        return ACCT_INVALID;
    ac_cmd_request r;
    ac_cmd_binding binding = {0};
    ac_cmd_list list;
    acct_rc rc = hook && hook->transfer == AC_INSTALL
                     ? ac_cmd_parse_creation(argv, argc, &r, &binding, &list)
                     : ac_cmd_parse_dispatch(argv, argc, &r, p.creation ? &binding : NULL, &list,
                                             &out->group_error);
    /* The archive requires both raw configuration sources, even for -M. */
    if (!rc && !hook && r.tool == AC_TOOL_USERADD && acct_archive_creation_required(p.domain))
        return ACCT_UNSUPPORTED;
    if (!rc && p.creation && r.tool == AC_TOOL_USERADD && binding.default_group &&
        (binding.own_group ||
         (!binding.no_group && p.creation->login.values[AC_DEF_USER_GROUPS].value))) {
        if (!(p.edit_tools & (UINT32_C(1) << AC_TOOL_GROUPADD)))
            return ACCT_UNSUPPORTED;
        binding.own_group = 1;
        r.scope = ACCT_MIXED;
    }
    if (!rc && p.creation && r.tool == AC_TOOL_USERDEL &&
        p.creation->login.values[AC_DEF_USER_GROUPS].value)
        r.scope = ACCT_MIXED;
    if (!rc && r.kind == AC_CMD_EDIT)
        rc = allow_edits(&p, &r);
    if (!rc && r.kind == AC_CMD_EDIT)
        rc = creation_inputs(&p, &binding, &r, !!hook);
    if (!rc && p.creation && (r.tool == AC_TOOL_USERADD || r.tool == AC_TOOL_GROUPADD))
        rc = creation_options(&pinned, &binding, &r);
    if (rc)
        return rc;
    ward_block_t storage = {0};
    rc = pin(&r, &binding, &list, &storage);
    if (rc)
        return rc;
    ac_create_buffer *buf = NULL;
    if (p.creation && r.tool == AC_TOOL_USERADD) {
        if (pinned.user_source) {
            if (pinned.default_group || (pinned.file.size && !pinned.file.data))
                rc = ACCT_INVALID;
            else if (pinned.file.size > AC_LINE_BYTES)
                rc = ACCT_LIMIT;
            else {
                buf = malloc(sizeof(*buf));
                if (!buf)
                    rc = ACCT_LIMIT;
                else if (pinned.file.size)
                    memcpy(buf->file, pinned.file.data, pinned.file.size);
            }
        } else if (pinned.file.size || pinned.file.data || pinned.mail_default != AC_UD_MAIL_UNSET)
            rc = ACCT_INVALID;
    }
    if (!rc)
        rc = r.kind == AC_CMD_EDIT ? edit(&p, &r, &binding, buf, request, until, out, hook)
                                   : inspect(&p, &r, request, until, out);
    if (buf) {
        (void)ward_memzero(buf, sizeof(*buf));
        free(buf);
    }
    unpin(&storage);
    return rc;
}
