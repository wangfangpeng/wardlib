#include "archive_import.h"
#include "archive_admin_internal.h"
#include "home_plan.h"
#include "ward_common.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define S(t) ((ac_span){(t), sizeof(t) - 1})
#define BIT(n) (UINT32_C(1) << (unsigned)(n))

typedef struct {
    ac_dispatch_profile profile;
    ac_archive_import_policy policy;
    ac_creation_policy creation;
    ac_home_plan home;
    ac_span group;
    char names[ACCT_BATCH_MAX][AC_ID_NAME_MAX];
    char primary[AC_ID_NAME_MAX], login[AC_LINE_BYTES], user[AC_LINE_BYTES];
} import_work;

static int same(ac_span a, ac_span b)
{
    return a.size == b.size && (!a.size || !memcmp(a.data, b.data, a.size));
}

static int creating(acct_scope op)
{
    return op == ACCT_IMPORT_USERADD || op == ACCT_IMPORT_GROUPADD;
}

static int supported(const ac_archive_import_policy *p, ac_scheme method)
{
    unsigned known = BIT(AC_SCHEME_SM3) | BIT(AC_SCHEME_SHA512) | BIT(AC_SCHEME_SHA256);
    return !(p->supported & ~known) &&
           (method == AC_SCHEME_SM3 || method == AC_SCHEME_SHA512 || method == AC_SCHEME_SHA256) &&
           (p->supported & BIT(method));
}

static uint32_t tool(acct_scope scope)
{
    switch (scope) {
    case ACCT_IMPORT_USERADD:
        return BIT(AC_TOOL_USERADD);
    case ACCT_IMPORT_USERMOD:
        return BIT(AC_TOOL_USERMOD);
    case ACCT_IMPORT_GROUPADD:
        return BIT(AC_TOOL_GROUPADD);
    case ACCT_IMPORT_GROUPMOD:
        return BIT(AC_TOOL_GROUPMOD);
    case ACCT_IMPORT_CHPASSWD:
        return AC_IMPORT_CHPASSWD_TOOL;
    default:
        return 0;
    }
}

static acct_rc permissions(const import_work *w, acct_scope scope)
{
    const ac_dispatch_profile *p = &w->profile;
    const ac_archive_import_policy *a = &w->policy;
    uint32_t allowed = (BIT(AC_EDIT_BOUND) - 2u);
    for (int k = ACCT_USER_LOCK; k <= ACCT_IMPORT_CHPASSWD; ++k)
        allowed |= ac_admin_mask((acct_scope)k);
    uint32_t bit = ac_admin_mask(scope);
    if (!p->domain || !p->deliver || ((p->edit_mask | p->side_effect_mask) & ~allowed) ||
        (p->edit_tools & ~((BIT(AC_TOOL_PWCK) - 1u) | AC_IMPORT_CHPASSWD_TOOL)) ||
        (p->sort_tools & ~(BIT(AC_TOOL_PWCK) | BIT(AC_TOOL_GRPCK))))
        return ACCT_INVALID;
    if (!(p->edit_tools & tool(scope)) || !(p->edit_mask & bit) || (p->side_effect_mask & bit) ||
        !supported(a, a->scheme) || a->allow_unverified != 1 || a->history_exception > 1 ||
        a->ipmi_managed || a->plaintext_required || !a->day || a->day > INT64_MAX)
        return ACCT_DENIED;
    return ACCT_OK;
}

/* A valued option consumes its following token even if it resembles
 * another option. Unknown names and repeated settings are never skipped. */
static int starts(ac_span x, ac_span prefix)
{
    return x.size >= prefix.size && !memcmp(x.data, prefix.data, prefix.size);
}

static acct_rc flags(const ac_span *argv, size_t argc, int useradd, ac_span *target, ac_span *group,
                     ac_archive_admin_result *out)
{
    int slot = 0, no_group = 0, no_home = 0;
    size_t i = 1;
    while (i < argc && argv[i].size && argv[i].data[0] == '-') {
        ac_span flag = argv[i++];
        if (same(flag, S("--")))
            break;
        if (same(flag, S("-p")) || same(flag, S("--password"))) {
            if (i == argc) {
                if (argc == 2)
                    out->exit_code = 2;
                return ACCT_FORMAT;
            }
            if (!same(argv[i++], S("@marker")))
                return ACCT_DENIED;
            if (slot++)
                return ACCT_FORMAT;
        } else if (same(flag, S("-p@marker")) || same(flag, S("--password=@marker"))) {
            if (slot++)
                return ACCT_FORMAT;
        } else if (!useradd) {
            return ACCT_UNSUPPORTED;
        } else if (same(flag, S("-M")) || same(flag, S("--no-create-home"))) {
            if (no_home++)
                return ACCT_FORMAT;
        } else if (same(flag, S("-N")) || same(flag, S("--no-user-group"))) {
            if (no_group++)
                return ACCT_FORMAT;
        } else if (starts(flag, S("-g")) || starts(flag, S("--gid=")) || same(flag, S("--gid"))) {
            if (group->data)
                return ACCT_FORMAT;
            if (same(flag, S("-g")) || same(flag, S("--gid"))) {
                if (i == argc)
                    return ACCT_FORMAT;
                *group = argv[i++];
            } else {
                size_t skip = flag.data[1] == '-' ? 6u : 2u;
                *group = (ac_span){flag.data + skip, flag.size - skip};
            }
            if (!ac_cmd_group_target(*group))
                return ACCT_FORMAT;
        } else {
            return ACCT_UNSUPPORTED;
        }
    }
    if (!slot || (useradd && (!no_group || !no_home || !group->size)) || argc - i != 1)
        return ACCT_FORMAT;
    *target = argv[i];
    return ACCT_OK;
}

/* Verify exact syntax before looking up any domain state. This projection
 * accepts the inert provider slot only. No option can choose the method. */
static acct_rc command(const ac_span *argv, size_t argc, acct_scope *scope, ac_span *target,
                       ac_span *group, ac_archive_admin_result *out)
{
    acct_rc rc = ac_cmd_validate_argv(argv, argc);
    if (rc)
        return rc;
    if (argc < 2)
        return ACCT_UNSUPPORTED;
    ac_span flag = argv[1];
    if (same(argv[0], S("chpasswd"))) {
        if (!same(flag, S("-e")) && !same(flag, S("--encrypted")))
            return ACCT_UNSUPPORTED;
        if (argc != 2) {
            if (argc == 4 && (same(argv[2], S("-c")) || same(argv[2], S("--crypt-method"))))
                out->exit_code = 2;
            return ACCT_FORMAT;
        }
        *scope = ACCT_IMPORT_CHPASSWD;
        return ACCT_OK;
    }
    if (same(argv[0], S("useradd")))
        *scope = ACCT_IMPORT_USERADD;
    else if (same(argv[0], S("usermod")))
        *scope = ACCT_IMPORT_USERMOD;
    else if (same(argv[0], S("groupadd")))
        *scope = ACCT_IMPORT_GROUPADD;
    else if (same(argv[0], S("groupmod")))
        *scope = ACCT_IMPORT_GROUPMOD;
    else
        return ACCT_UNSUPPORTED;
    return flags(argv, argc, *scope == ACCT_IMPORT_USERADD, target, group, out);
}

static acct_rc select_row(import_work *w, acct_scope scope, size_t i, ac_span name)
{
    ac_archive_admin_access *a = &w->policy.access[i];
    if (!ac_cmd_group_target(name))
        return ACCT_FORMAT;
    if (same(name, S("root")) || a->purpose != scope || !a->target.data || !same(name, a->target) ||
        !a->identity || a->identity == UINT32_MAX ||
        ((creating(scope) || acct_group_marker(scope)) && !ac_admin_owner(a->owner, (ac_owner){0})))
        return ACCT_DENIED;
    for (size_t j = 0; j < i; j++)
        if (same(name, w->policy.access[j].target) || a->identity == w->policy.access[j].identity)
            return ACCT_CONFLICT;
    memcpy(w->names[i], name.data, name.size);
    a->target = (ac_span){w->names[i], name.size};
    return ACCT_OK;
}

/* All rows are checked and copied before erasing the bounded input and
 * invoking any monitor. Trailing LF is optional, empty rows never are. */
static acct_rc targets(import_work *w, acct_scope scope, ac_span name, const ac_import_input *input)
{
    size_t count = w->policy.count;
    if (!count || count > ACCT_BATCH_MAX)
        return ACCT_LIMIT;
    if (scope != ACCT_IMPORT_CHPASSWD)
        return input || count != 1 ? ACCT_INVALID : select_row(w, scope, 0, name);
    if (!input || !input->used || input->used > sizeof(input->bytes))
        return ACCT_INVALID;
    size_t start = 0, i = 0;
    while (start < input->used) {
        if (i >= count)
            return ACCT_FORMAT;
        size_t end = start;
        while (end < input->used && input->bytes[end] != '\n')
            ++end;
        ac_span suffix = S(":@marker");
        if (end - start <= suffix.size ||
            memcmp(input->bytes + end - suffix.size, suffix.data, suffix.size))
            return ACCT_FORMAT;
        acct_rc rc =
            select_row(w, scope, i++, (ac_span){input->bytes + start, end - start - suffix.size});
        if (rc)
            return rc;
        start = end + 1;
    }
    return i == count ? ACCT_OK : ACCT_FORMAT;
}

acct_rc ac_import_permitted(const ac_dispatch_profile *p, const ac_archive_import_policy *policy,
                            const ac_import_input *input)
{
    import_work *w = calloc(1, sizeof(*w));
    if (!w)
        return ACCT_LIMIT;
    w->profile = *p;
    w->policy = *policy;
    acct_rc rc = permissions(w, ACCT_IMPORT_CHPASSWD);
    if (!rc)
        rc = targets(w, ACCT_IMPORT_CHPASSWD, (ac_span){0}, input);
    (void)ward_memzero(w, sizeof(*w));
    free(w);
    return rc;
}

static acct_rc configuration(import_work *w, acct_scope scope, ac_span group)
{
    if (!creating(scope))
        return ACCT_OK;
    ac_archive_import_policy *p = &w->policy;
    if (!w->profile.creation || w->profile.creation->grant != p->access[0].grant ||
        !p->login_source || !p->login.data || !p->login.size || p->login.size > sizeof(w->login))
        return ACCT_DENIED;
    w->creation = *w->profile.creation;
    w->profile.creation = &w->creation;
    ac_creation_policy *cfg = &w->creation;
    /* One immutable login.defs source. Never replace an active allocation
     * policy with a second source, or drop exclusions and probe limits. */
    if (cfg->login.source)
        return ACCT_CONFLICT;
    memcpy(w->login, p->login.data, p->login.size);
    p->login.data = w->login;
    if (ac_defaults_parse(p->login, p->login_source, &cfg->login, NULL))
        return ACCT_FORMAT;
    if (scope == ACCT_IMPORT_USERADD) {
        if (!p->primary || p->primary == UINT32_MAX || !cfg->user_source || !cfg->file.data ||
            !cfg->file.size || cfg->file.size > sizeof(w->user) ||
            cfg->mail_default > AC_UD_MAIL_YES)
            return ACCT_DENIED;
        memcpy(w->user, cfg->file.data, cfg->file.size);
        cfg->file.data = w->user;
        memcpy(w->primary, group.data, group.size);
        w->group = (ac_span){w->primary, group.size};
    }
    return ACCT_OK;
}

static acct_rc create(import_work *w, const ac_image *src, ac_image *dest, ac_scratch *index)
{
    const ac_archive_import_policy *p = &w->policy;
    const ac_archive_admin_access *a = p->access;
    ac_span files[AC_TABLES];
    for (size_t i = 0; i < AC_TABLES; ++i)
        files[i] = ac_image_table(src, (ac_kind)i);
    if (ac_index_files(files, src->gshadow, src->split, index).error)
        return ACCT_RECOVERY;
    if (a->purpose == ACCT_IMPORT_GROUPADD) {
        const ac_span args[] = {S("groupadd"), a->target};
        return ac_dispatch_import_create(&w->profile, index, args, 2, src, dest);
    }
    const ac_span args[] = {S("useradd"), S("-N"), S("-g"), w->group, S("-M"), a->target};
    ac_home_config config = {p->login,        w->creation.file,
                             p->login_source, w->creation.user_source,
                             index,           (ac_user_mail)w->creation.mail_default};
    acct_rc rc = ac_home_preflight(&config, args, 6, &w->home, NULL);
    if (rc || w->home.create)
        return rc ? rc : ACCT_UNSUPPORTED;
    return ac_dispatch_import_create(&w->profile, index, args, 6, src, dest);
}

/* Preserve a recognized previous value exactly once. If the old field
 * is merely a fixture sentinel there is nothing encodable to append.
 * Existing entries are borrowed, so encode into separate storage. */
static acct_rc remember(const ac_archive_import_policy *p, ac_image *image, ac_span old,
                        const ac_subject *s, size_t *exceptions)
{
    size_t pos = 0;
    while (pos < image->ids.count && image->ids.rows[pos].owner.account != s->owner.account)
        ++pos;
    if (pos == image->ids.count)
        return ACCT_RECOVERY;
    ac_history_row *row = &image->history[pos];
    ac_history list;
    if (!row->length ||
        ac_history_read((ac_span){row->data, row->length - 1}, s, row->owner, &list))
        return ACCT_RECOVERY;
    if (!list.count && same(old, S("!")))
        return ACCT_OK;
    if (!p->history_exception)
        return ACCT_DENIED;
    ++*exceptions;
    if (same(old, S("!")) || same(old, S("FIXTURE")) || same(old, S("!FIXTURE")))
        return ACCT_OK;
    if (old.size && old.data[0] == '!') {
        old.data++;
        old.size--;
    }
    ac_format format = ac_classify(old);
    if (format.category != AC_RECOGNIZED || !supported(p, format.scheme))
        return ACCT_DENIED;
    if (list.count == AC_HISTORY_MAX)
        return ACCT_LIMIT;
    list.entries[list.count++] = old;
    ac_history_row next = {.owner = row->owner};
    ac_id_result rc = ac_history_write(s, &list, next.data, sizeof(next.data), &next.length);
    if (!rc)
        *row = next;
    (void)ward_memzero(&next, sizeof(next));
    return rc ? ACCT_LIMIT : ACCT_OK;
}

static acct_rc replace(ac_table *table, const ac_record *row, int group, uint64_t day)
{
    char label[32] = "!IMPORT";
    size_t width = sizeof("!IMPORT") - 1;
    if (!group) {
        int written = snprintf(label, sizeof(label), "!IMPORT:%llu", (unsigned long long)day);
        if (written < 0 || (size_t)written >= sizeof(label))
            return ACCT_LIMIT;
        width = (size_t)written;
    }
    ac_span last = row->fields[group ? 1 : 2];
    size_t start = (size_t)(row->fields[1].data - table->bytes);
    size_t end = (size_t)(last.data - table->bytes) + last.size;
    size_t tail = table->length - end;
    if (width > sizeof(table->bytes) - start - tail)
        return ACCT_LIMIT;
    memmove(table->bytes + start + width, table->bytes + end, tail);
    memcpy(table->bytes + start, label, width);
    size_t n = start + width + tail;
    if (n < table->length)
        memset(table->bytes + n, 0, table->length - n);
    table->length = n;
    return ACCT_OK;
}

static acct_rc project_user(ac_admin_job *job, const ac_archive_admin_access *a, ac_span old,
                            ac_id_map *expected)
{
    ac_id_snapshot id;
    if (ac_id_read(expected, a->target, &id) || id.target.uid != a->identity)
        return ACCT_CONFLICT;
    if (a->purpose == ACCT_IMPORT_USERADD) {
        if (id.target.credential != 1 || id.target.marked || !same(old, S("!")))
            return ACCT_RECOVERY;
        return ac_id_apply(expected, &id, (ac_id_edit){.op = AC_MARK}) ? ACCT_LIMIT : ACCT_OK;
    }
    if (!ac_admin_owner(id.target.owner, a->owner))
        return ACCT_DENIED;
    if (same(old, S("!IMPORT")))
        return id.target.marked ? ACCT_OK : ACCT_DENIED;
    const import_work *w = job->context;
    acct_rc rc = remember(&w->policy, job->candidate, old, &id.target, &job->exceptions);
    return rc ? rc : ac_admin_advance(expected, a->target, 1);
}

static acct_rc project(ac_admin_job *job, const ac_archive_admin_access *a, ac_id_map *expected,
                       ac_scratch *scratch)
{
    ac_image *image = job->candidate;
    const import_work *w = job->context;
    int group = acct_group_marker(a->purpose);
    ac_kind file = group ? AC_GSHADOW : AC_SHADOW;
    ac_record public_row, protected_row;
    ac_id_result found =
        ac_image_find(image, group ? AC_GROUP : AC_PASSWD, a->target, &public_row, NULL);
    if (found)
        return found == AC_ID_MISSING ? ACCT_NOT_FOUND : ACCT_RECOVERY;
    if (public_row.number[2] != a->identity || !same(public_row.fields[1], S("x")))
        return ACCT_DENIED;
    if (a->purpose == ACCT_IMPORT_USERADD &&
        (public_row.number[3] != w->policy.primary ||
         !same(public_row.fields[5], (ac_span){w->home.home, w->home.home_size})))
        return ACCT_CONFLICT;
    if (ac_image_find(image, file, a->target, &protected_row, NULL))
        return ACCT_RECOVERY;
    ac_span old = protected_row.fields[1];
    if (group) {
        if (!ac_admin_unique_group(image, a->target, scratch))
            return ACCT_CONFLICT;
        if (old.size && !same(old, S("!")) && !same(old, S("!FIXTURE")) &&
            !same(old, S("FIXTURE")) && !same(old, S("!IMPORT")))
            return ACCT_DENIED;
    } else {
        acct_rc rc = project_user(job, a, old, expected);
        if (rc)
            return rc;
    }
    if (same(old, S("!IMPORT")))
        return ACCT_OK;
    acct_rc rc = replace(&image->tables[file], &protected_row, group, w->policy.day);
    if (!rc && !group)
        rc = acct_check_age(image, a->target);
    if (!rc)
        job->changes++;
    return rc;
}

static acct_rc prepare(acct_domain *d, ac_admin_job *job)
{
    import_work *w = job->context;
    ac_scratch index;
    if (ac_image_check(d->current, &d->checkpoint, &index))
        return ACCT_RECOVERY;
    job->candidate = malloc(sizeof(*job->candidate));
    if (!job->candidate)
        return ACCT_LIMIT;
    acct_scope scope = job->access->purpose;
    ac_id_map expected = d->checkpoint;
    if (creating(scope)) {
        acct_rc rc = create(w, d->current, job->candidate, &index);
        if (rc)
            return rc;
        const ac_id_map *ids = &job->candidate->ids;
        if (scope == ACCT_IMPORT_USERADD) {
            ac_id_snapshot created;
            if (ac_id_read(ids, job->access->target, &created) ||
                created.target.owner.account != expected.version.issued + 1 ||
                created.target.owner.serial != expected.version.epoch + 1)
                return ACCT_CONFLICT;
        }
        /* Creation, age defaults and home projection were all verified
         * by the normal bounded image rewrites, without a commit. */
        expected = *ids;
    } else {
        *job->candidate = *d->current;
    }
    for (size_t i = 0; i < job->count; ++i) {
        acct_rc rc = project(job, &job->access[i], &expected, &index);
        if (rc)
            return rc;
    }
    job->candidate->ids = expected;
    if (ac_image_check(job->candidate, &expected, &index))
        return ACCT_RECOVERY;
    if (!job->changes) {
        ac_image_clear(job->candidate);
        free(job->candidate);
        job->candidate = NULL;
    }
    return ACCT_OK;
}

acct_rc ac_archive_import_run(const ac_dispatch_profile *profile,
                              const ac_archive_import_policy *policy, const ac_span *argv,
                              size_t argc, ac_import_input *input, uint64_t request, uint64_t until,
                              ac_archive_admin_result *out)
{
    if (out)
        *out = (ac_archive_admin_result){.exit_code = -1};
    import_work *w = NULL;
    acct_scope scope = ACCT_SCOPE_NONE;
    ac_span target = {0}, group = {0};
    acct_rc rc = out ? command(argv, argc, &scope, &target, &group, out) : ACCT_INVALID;
    if (!rc && (!profile || !policy || !request || !until))
        rc = ACCT_INVALID;
    if (!rc) {
        w = calloc(1, sizeof(*w));
        if (!w)
            rc = ACCT_LIMIT;
    }
    if (!rc) {
        w->profile = *profile;
        w->policy = *policy;
        rc = permissions(w, scope);
    }
    if (!rc)
        rc = targets(w, scope, target, input);
    if (input)
        (void)ward_memzero(input, sizeof(*input));
    if (!rc)
        rc = configuration(w, scope, group);
    if (!rc) {
        ac_admin_job job = {.access = w->policy.access,
                            .count = w->policy.count,
                            .request = request,
                            .until = until,
                            .context = w,
                            .prepare = prepare};
        rc = ac_admin_execute(&w->profile, &job, out);
        if (rc == ACCT_UNKNOWN && out->edit.id.request)
            out->notice = S("Original length and strength were not verified. Outcome pending. "
                            "Check the original operation ID.\n");
        else if (!rc)
            out->notice = job.exceptions ? S("Original length and strength were not verified. A "
                                             "history exception was used.\n")
                                         : S("Original length and strength were not verified.\n");
    }
    if (w) {
        (void)ward_memzero(w, sizeof(*w));
        free(w);
    }
    return rc;
}
