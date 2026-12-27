#include "archive_admin_internal.h"

#include <stdlib.h>
#include <string.h>

#define S(t) ((ac_span){(t), sizeof(t) - 1})
#define BIT(n) (UINT32_C(1) << (unsigned)(n))

_Static_assert((unsigned)AC_EDIT_BOUND + ACCT_IMPORT_CHPASSWD - ACCT_USER_LOCK < 32,
               "marker permissions");

uint32_t ac_admin_mask(acct_scope purpose)
{
    return acct_marker_scope(purpose) ? BIT(AC_EDIT_BOUND + (purpose - ACCT_USER_LOCK)) : 0;
}

static int equals(ac_span x, ac_span y)
{
    return x.size == y.size && (!x.size || !memcmp(x.data, y.data, x.size));
}

static int key(ac_domain x, ac_domain y)
{
    return x.root == y.root && x.ns == y.ns && x.id == y.id;
}

int ac_admin_owner(ac_owner x, ac_owner y)
{
    return key(x.domain, y.domain) && x.serial == y.serial && x.account == y.account;
}

static acct_scope option(ac_span tool, ac_span flag)
{
    if (equals(tool, S("usermod"))) {
        if (equals(flag, S("-L")) || equals(flag, S("--lock")))
            return ACCT_USER_LOCK;
        if (equals(flag, S("-U")) || equals(flag, S("--unlock")))
            return ACCT_USER_UNLOCK;
    } else if (equals(tool, S("gpasswd"))) {
        if (equals(flag, S("-r")) || equals(flag, S("--remove-password")))
            return ACCT_GROUP_CLEAR;
        if (equals(flag, S("-R")) || equals(flag, S("--restrict")))
            return ACCT_GROUP_RESTRICT;
    }
    return ACCT_SCOPE_NONE;
}

static acct_rc permission(const ac_dispatch_profile *p, const ac_archive_admin_access *a,
                          acct_scope scope, ac_span name)
{
    uint32_t markers = ac_admin_mask(ACCT_USER_LOCK) | ac_admin_mask(ACCT_USER_UNLOCK) |
                       ac_admin_mask(ACCT_GROUP_CLEAR) | ac_admin_mask(ACCT_GROUP_RESTRICT);
    uint32_t known = (BIT(AC_EDIT_BOUND) - 2u) | markers;
    uint32_t required = ac_admin_mask(scope);
    int group = acct_group_marker(scope);
    uint32_t tool = BIT(group ? AC_TOOL_GPASSWD : AC_TOOL_USERMOD);
    if (!p || !a || !p->domain || !p->deliver || (p->edit_tools & ~(BIT(AC_TOOL_PWCK) - 1u)) ||
        (p->sort_tools & ~(BIT(AC_TOOL_PWCK) | BIT(AC_TOOL_GRPCK))) ||
        ((p->edit_mask | p->side_effect_mask) & ~known))
        return ACCT_INVALID;
    if (!(p->edit_tools & tool) || !(p->edit_mask & required) || (p->side_effect_mask & required) ||
        a->purpose != scope || !a->target.data || !equals(a->target, name) || !a->identity ||
        a->identity == UINT32_MAX || equals(name, S("root")) ||
        (group && !ac_admin_owner(a->owner, (ac_owner){0})))
        return ACCT_DENIED;
    return ACCT_OK;
}

/* Recheck the monitor projection on both sides of the delivery callback.
 * No username or predicted GID can stand in for a different epoch. */
static acct_rc authorize(const acct_domain *d, const acct_execution *who, const ac_admin_job *m)
{
    if (acct_held(d))
        return ACCT_BUSY;
    for (size_t i = 0; i < m->count; i++) {
        const ac_archive_admin_access *a = &m->access[i];
        if (a->purpose != m->access[0].purpose || !key(d->cfg.key, a->key) ||
            who->grant != a->grant || who->session != a->session || who->service != a->service ||
            !a->issued || a->issued > who->now || who->now >= m->until || m->until > a->expires ||
            a->expires > who->expires)
            return ACCT_DENIED;
        if (d->tx.epoch != a->epoch || d->current->ids.version.config != a->config)
            return ACCT_CONFLICT;
        if (acct_group_marker(a->purpose) && !d->cfg.gshadow)
            return ACCT_UNSUPPORTED;
    }
    return ACCT_OK;
}

int ac_admin_unique_group(const ac_image *image, ac_span target, ac_scratch *scratch)
{
    ac_span files[AC_TABLES];
    for (size_t i = 0; i < AC_TABLES; i++)
        files[i] = ac_image_table(image, (ac_kind)i);
    if (ac_index_files(files, image->gshadow, image->split, scratch).error)
        return 0;
    size_t count = 0;
    for (size_t i = 0; i < scratch->used[AC_GROUP]; i++)
        count += (size_t)equals(target, scratch->rows[AC_GROUP][i].name);
    return count == 1;
}

/* Only inert fixture labels are defined. Never strip an unknown marker
 * or turn a disabled user field into an empty one. */
static acct_rc select_label(acct_scope purpose, ac_span src, ac_span *dst)
{
    if (!equals(src, S("FIXTURE")) && !equals(src, S("!FIXTURE")) &&
        !(acct_group_marker(purpose) && (!src.size || equals(src, S("!")))))
        return ACCT_DENIED;
    switch (purpose) {
    case ACCT_USER_LOCK:
        *dst = S("!FIXTURE");
        break;
    case ACCT_USER_UNLOCK:
        *dst = S("FIXTURE");
        break;
    case ACCT_GROUP_CLEAR:
        *dst = S("");
        break;
    case ACCT_GROUP_RESTRICT:
        *dst = S("!");
        break;
    default:
        return ACCT_INVALID;
    }
    return ACCT_OK;
}

/* Every real user transition consumes a credential generation, including
 * the first unlock of an imported !FIXTURE whose local marked flag is 0.
 * Neither the stable owner, history nor the independent disable bit moves. */
acct_rc ac_admin_advance(ac_id_map *expected, ac_span name, int lock)
{
    ac_id_snapshot id;
    if (ac_id_read(expected, name, &id))
        return ACCT_RECOVERY;
    ac_id_result rc = ac_id_apply(expected, &id, (ac_id_edit){.op = AC_CREDENTIAL});
    if (!rc && id.target.marked != lock) {
        if (ac_id_read(expected, name, &id))
            return ACCT_RECOVERY;
        rc = ac_id_apply(expected, &id, (ac_id_edit){.op = lock ? AC_MARK : AC_UNMARK});
    }
    return rc == AC_ID_LIMIT ? ACCT_LIMIT : rc ? ACCT_RECOVERY : ACCT_OK;
}

static acct_rc prepare(acct_domain *d, ac_admin_job *m)
{
    ac_scratch scratch;
    const ac_image *src = d->current;
    const ac_archive_admin_access *a = m->access;
    int group = acct_group_marker(a->purpose);
    ac_kind file = group ? AC_GSHADOW : AC_SHADOW;
    if (ac_image_check(src, &d->checkpoint, &scratch))
        return ACCT_RECOVERY;
    ac_record public_row, protected_row;
    ac_id_result found =
        ac_image_find(src, group ? AC_GROUP : AC_PASSWD, a->target, &public_row, NULL);
    if (found)
        return found == AC_ID_MISSING ? ACCT_NOT_FOUND : ACCT_RECOVERY;
    if (!equals(public_row.fields[1], S("x")) || public_row.number[2] != a->identity)
        return ACCT_DENIED;
    if (group && !ac_admin_unique_group(src, a->target, &scratch))
        return ACCT_CONFLICT;
    if (ac_image_find(src, file, a->target, &protected_row, NULL))
        return ACCT_RECOVERY;
    ac_span old = protected_row.fields[1], next;
    acct_rc rc = select_label(a->purpose, old, &next);
    if (rc)
        return rc;
    if (!group) {
        ac_id_snapshot id;
        if (ac_id_read(&src->ids, a->target, &id) || !ac_admin_owner(id.target.owner, a->owner) ||
            id.target.uid != a->identity || (id.target.marked && !equals(old, S("!FIXTURE"))))
            return ACCT_DENIED;
    }
    if (equals(old, next))
        return ACCT_OK;
    const ac_table *table = &src->tables[file];
    if (next.size > AC_TABLE_BYTES - (table->length - old.size))
        return ACCT_LIMIT;
    m->candidate = malloc(sizeof(*m->candidate));
    if (!m->candidate)
        return ACCT_LIMIT;
    *m->candidate = *src;
    ac_table *dest = &m->candidate->tables[file];
    size_t start = (size_t)(old.data - table->bytes);
    size_t end = start + old.size;
    memcpy(dest->bytes + start, next.data, next.size);
    memcpy(dest->bytes + start + next.size, table->bytes + end, table->length - end);
    dest->length = table->length - old.size + next.size;
    if (dest->length < table->length)
        memset(dest->bytes + dest->length, 0, table->length - dest->length);
    ac_id_map expected = d->checkpoint;
    if (!group)
        rc = ac_admin_advance(&expected, a->target, a->purpose == ACCT_USER_LOCK);
    if (rc)
        return rc;
    m->candidate->ids = expected;
    return ac_image_check(m->candidate, &expected, &scratch) ? ACCT_RECOVERY : ACCT_OK;
}

static acct_rc reserve(acct_domain *d, acct_execution *who, void *ctx)
{
    ac_admin_job *m = ctx;
    acct_rc rc = authorize(d, who, m);
    if (!rc && m->request <= d->tx.last_request)
        return ACCT_CONFLICT;
    if (!rc)
        rc = m->prepare(d, m);
    if (!rc)
        rc = acct_refresh(d, who, (acct_deadline){who->now, m->until});
    if (rc)
        return rc;
    m->edit.kind = AC_CMD_EDIT;
    if (!m->candidate) {
        m->edit.unchanged = 1;
        return ACCT_OK;
    }
    return acct_reserve_marker(d, who, m->request, m->access->purpose, m->until, &m->edit.id);
}

static acct_rc apply(acct_domain *d, acct_execution *who, void *ctx)
{
    ac_admin_job *m = ctx;
    acct_rc rc = authorize(d, who, m);
    if (rc)
        return rc;
    return acct_commit_marker(d, who, m->edit.id, m->access->epoch, &m->candidate, m->changes,
                              m->exceptions, &m->edit.receipt);
}

static acct_rc resolve(acct_domain *d, ac_dispatch_result *edit, acct_rc cause)
{
    edit->cause = cause;
    ac_tx_result status;
    acct_rc rc = acct_lookup(d, edit->id, &status);
    if (!rc && status.outcome == AC_TX_RESERVED)
        rc = acct_cancel_op(d, edit->id, &status);
    if (rc || status.outcome != AC_TX_OLD)
        return ACCT_UNKNOWN;
    edit->receipt = status;
    return cause;
}

acct_rc ac_admin_execute(const ac_dispatch_profile *profile, ac_admin_job *job,
                         ac_archive_admin_result *out)
{
    const ac_dispatch_profile p = *profile;
    acct_rc rc = acct_locked(p.domain, job, reserve);
    if (!rc && !job->edit.unchanged) {
        rc = p.deliver(p.context, job->edit.id);
        if (!rc)
            rc = acct_locked(p.domain, job, apply);
        if (rc)
            rc = resolve(p.domain, &job->edit, rc);
        else if (job->edit.receipt.outcome != AC_TX_NEW)
            rc = ACCT_UNKNOWN;
    }
    if (job->candidate) {
        ac_image_clear(job->candidate);
        free(job->candidate);
        job->candidate = NULL;
    }
    out->edit = job->edit;
    if (!rc)
        out->exit_code = 0;
    return rc;
}

acct_rc ac_archive_admin_run(const ac_dispatch_profile *profile,
                             const ac_archive_admin_access *access, const ac_span *argv,
                             size_t argc, uint64_t request, uint64_t until,
                             ac_archive_admin_result *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_archive_admin_result){.exit_code = -1};
    acct_rc rc = ac_cmd_validate_argv(argv, argc);
    if (rc)
        return rc;
    acct_scope scope = argc > 1 ? option(argv[0], argv[1]) : ACCT_SCOPE_NONE;
    if (!scope)
        return ACCT_UNSUPPORTED;
    if (argc != 3 || !ac_cmd_group_target(argv[2])) {
        if (argc == 4 && option(argv[0], argv[2]) && option(argv[0], argv[2]) != scope &&
            ac_cmd_group_target(argv[3]))
            out->exit_code = 2;
        return ACCT_FORMAT;
    }
    if (!request || !until)
        return ACCT_INVALID;
    rc = permission(profile, access, scope, argv[2]);
    if (rc)
        return rc;
    char name[AC_ID_NAME_MAX];
    memcpy(name, argv[2].data, argv[2].size);
    ac_archive_admin_access a = *access;
    a.target = (ac_span){name, argv[2].size};
    ac_admin_job job = {.access = &a,
                        .count = 1,
                        .changes = 1,
                        .request = request,
                        .until = until,
                        .prepare = prepare};
    return ac_admin_execute(profile, &job, out);
}
