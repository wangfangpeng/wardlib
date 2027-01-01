#include "api_state.h"
#include "api_groups.h"
#include "api_ranges.h"
#include "api_disk.h"
#include "user_defaults.h"
#include "ward_common.h"
#include <stdlib.h>
#include <string.h>

static ac_span span(const ad_source *f)
{
    return (ac_span){f->text, f->size};
}

int ac_api_ordinary_ids(const acct_view *v, uint64_t uid, uint64_t gid)
{
    const ad_sources *s = v->sources;
    ac_defaults defs;
    if (!s || !s->user.inode || ac_defaults_parse(span(&s->login), s->generation, &defs, NULL) ||
        !ac_host_ranges(&defs, NULL))
        return 0;
    return uid >= defs.values[AC_DEF_UID_MIN].value && uid <= defs.values[AC_DEF_UID_MAX].value &&
           gid >= defs.values[AC_DEF_GID_MIN].value && gid <= defs.values[AC_DEF_GID_MAX].value;
}

acct_rc ac_api_settings_read(const acct_view *v, ac_api_settings *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_api_settings){0};
    acct_rc rc = ac_api_view_current(v);
    if (rc)
        return rc;
    if (!v->sources || !v->image || v->who.role != ACCT_ADMIN ||
        !(v->who.allowed & (AC_API_COMMANDS | AC_API_SYSTEM_FORCE)))
        return ACCT_DENIED;
    const ad_sources *s = v->sources;
    ac_api_store *store = v->domain->store;
    rc = ad_enter(store, 0);
    if (rc)
        return rc;
    rc = ad_load(store, 0);
    if (!rc &&
        (store->active.ids.version.epoch != v->summary.epoch || !ad_sources_current(store->dir, s)))
        rc = ACCT_CONFLICT;
    rc = ad_leave(store, rc);
    if (!rc) {
        *out = (ac_api_settings){
            .login = span(&s->login), .has_login = !!s->login.inode, .generation = s->generation};
        if (v->who.allowed != AC_API_SYSTEM_FORCE) {
            out->user = span(&s->user);
            out->has_user = !!s->user.inode;
        }
    }
    return rc;
}

void ac_api_config_clear(ad_config *c)
{
    if (c->pinned) {
        (void)ward_memzero(c->pinned, sizeof(*c->pinned));
        free(c->pinned);
    }
    if (c->previous) {
        (void)ward_memzero(c->previous, sizeof(*c->previous));
        free(c->previous);
    }
    if (c->next) {
        (void)ward_memzero(c->next, c->length);
        free(c->next);
    }
    *c = (ad_config){0};
}

static acct_rc parse(const ac_image *image, const ad_sources *s, ac_span file, ac_user_source *src,
                     ac_defaults *login, ac_scratch *index, ac_user_defaults *out)
{
    ac_span files[AC_TABLES];
    for (int i = 0; i < AC_TABLES; ++i)
        files[i] = ac_image_table(image, (ac_kind)i);
    if (ac_index_files(files, image->gshadow, image->split, index).error)
        return ACCT_FORMAT;
    if (ac_defaults_parse(span(&s->login), s->generation, login, NULL))
        return ACCT_FORMAT;
    *src = (ac_user_source){.file = file,
                            .source = s->generation,
                            .index = index,
                            .login = login,
                            .mail_default = AC_UD_MAIL_NO};
    return ac_user_defaults_read(src, out, NULL) ? ACCT_FORMAT : ACCT_OK;
}

/* An unrelated group change may invalidate an explicit primary or additional
 * group in useradd's configuration. Validate both projections before commit. */
acct_rc ac_api_config_pin(const acct_view *v, acct_plan *p)
{
    const ad_sources *s = v->sources;
    if (!s || !s->generation || !p->image)
        return ACCT_DENIED;
    if ((v->scope.mask & AC_API_NO_LOG) && !s->user.inode)
        return ACCT_DENIED;
    if (s->login.inode || s->user.inode) {
        if (v->scope.mask == AC_API_IMPORT)
            return ACCT_DENIED;
        ac_user_source src;
        ac_defaults login;
        ac_scratch index;
        ac_user_defaults old, next;
        acct_rc rc = parse(v->image, s, span(&s->user), &src, &login, &index, &old);
        if (rc)
            return rc;
        /* select_template checks this exact source line at preparation. */
        if ((v->scope.mask & AC_API_HOME) && old.lines[AC_UD_USRSKEL])
            p->config.single_tree = 1;
        /* A broad grant alone is not a creation. The identity high-water
         * mark advances even if the same batch also removes an account. */
        if (s->user.inode && p->image->ids.version.issued > v->image->ids.version.issued &&
            (old.create_mail || (old.log_init && !(v->scope.mask & AC_API_NO_LOG))))
            return ACCT_DENIED;
        rc = parse(p->image, s, span(&s->user), &src, &login, &index, &next);
        if (rc || old.group != next.group || old.group_count != next.group_count ||
            memcmp(old.groups, next.groups, old.group_count * sizeof(old.groups[0])))
            return ACCT_CONFLICT;
        unsigned limit = (unsigned)login.values[AC_DEF_GROUP_MEMBERS].value;
        if (limit && (p->changed & (1u << AC_GROUP))) {
            /* Reject expansion before a caller can commit this plan. */
            ac_table *projected = malloc(sizeof(*projected));
            if (!projected)
                return ACCT_LIMIT;
            rc = ad_groups_pack(&p->image->tables[AC_GROUP], limit, projected, NULL);
            (void)ward_memzero(projected, sizeof(*projected));
            free(projected);
            if (rc)
                return rc;
        }
        p->config.group_limit = limit;
    }
    p->config.pinned = malloc(sizeof(*s));
    if (!p->config.pinned)
        return ACCT_LIMIT;
    memcpy(p->config.pinned, s, sizeof(*s));
    return ACCT_OK;
}

static int same(ac_span a, ac_span b)
{
    return a.size == b.size && (!a.size || !memcmp(a.data, b.data, a.size));
}

/* Reconstruct the edit with the existing typed grammar. The executor cannot
 * smuggle a new read-only key, change an unknown line, or delete a comment
 * by handing the storage layer raw replacement bytes. */
static acct_rc allowed(const acct_view *v, ac_span candidate, int *complete)
{
    *complete = 0;
    const ad_sources *s = v->sources;
    ac_user_source src;
    ac_defaults login;
    ac_scratch index;
    ac_user_defaults old, next;
    acct_rc rc = parse(v->image, s, span(&s->user), &src, &login, &index, &old);
    if (rc)
        return rc;
    ac_user_source other = src;
    other.file = candidate;
    if (ac_user_defaults_read(&other, &next, NULL))
        return ACCT_FORMAT;
    int full = !old.lines[AC_UD_USRSKEL] && !old.warnings;
    for (size_t i = 0; i < AC_UD_KEYS; ++i)
        if (i != AC_UD_USRSKEL && !old.lines[i])
            full = 0;
    if (same(src.file, candidate)) {
        /* An explicit edit may still add a missing built-in line. A
         * read-only -D never enters the planner. A fully rendered file
         * remains a no-op, including its backup and generation. */
        *complete = full && candidate.size && candidate.data[candidate.size - 1] == '\n';
        return ACCT_OK;
    }
    static const char *const flags[AC_UD_KEYS] = {[AC_UD_HOME] = "-b",
                                                  [AC_UD_EXPIRE] = "-e",
                                                  [AC_UD_INACTIVE] = "-f",
                                                  [AC_UD_GROUP] = "-g",
                                                  [AC_UD_SHELL] = "-s"};
    ac_span argv[2 + 2 * AC_UD_KEYS] = {{"useradd", 7}, {"-D", 2}};
    size_t argc = 2;
    int changed = 0;
    for (size_t i = 0; i < AC_UD_KEYS; ++i) {
        if (!!old.lines[i] == !!next.lines[i] && same(old.values[i], next.values[i]))
            continue;
        if (!flags[i] || !next.lines[i])
            return ACCT_DENIED;
        if (i != AC_UD_GROUP || old.group != next.group)
            changed = 1;
        argv[argc++] = (ac_span){flags[i], 2};
        argv[argc++] = next.values[i];
    }
    if (argc == 2) {
        /* A repeated assignment may complete an unterminated final line. */
        return candidate.size == src.file.size + 1 && src.file.size &&
                       src.file.data[src.file.size - 1] != '\n' &&
                       candidate.data[src.file.size] == '\n' &&
                       !memcmp(src.file.data, candidate.data, src.file.size)
                   ? ACCT_OK
                   : ACCT_DENIED;
    }
    char *rendered = malloc(AC_LINE_BYTES);
    if (!rendered)
        return ACCT_LIMIT;
    ac_user_result info;
    int ok = ac_user_defaults_command(&src, argv, argc, rendered, AC_LINE_BYTES, &info, NULL) ==
                 AC_DEF_OK &&
             info.action == AC_UD_EDIT && same((ac_span){rendered, info.length}, candidate);
    (void)ward_memzero(rendered, AC_LINE_BYTES);
    free(rendered);
    *complete = ok && full && changed;
    return ok ? ACCT_OK : ACCT_DENIED;
}

static acct_rc defaults_plan(const acct_view *v, ac_span candidate, int normalize, acct_plan **out)
{
    if (!out)
        return ACCT_INVALID;
    *out = NULL;
    if (!v || !candidate.data || !candidate.size)
        return ACCT_INVALID;
    if (candidate.size > AC_LINE_BYTES)
        return ACCT_LIMIT;
    acct_rc rc = ac_api_view_current(v);
    if (rc)
        return rc;
    if (!v->image || !v->sources || v->who.role != ACCT_ADMIN || v->scope.mask != AC_API_DEFAULTS ||
        !v->sources->parent)
        return ACCT_DENIED;
    acct_result r;
    rc = acct_lookup(v->domain, &v->who, &v->id, &r);
    if (rc || r.phase != ACCT_RESERVED || r.epoch != v->summary.epoch)
        return rc ? rc : ACCT_CONFLICT;
    acct_plan *p = calloc(1, sizeof(*p));
    if (!p)
        return ACCT_LIMIT;
    p->image = malloc(sizeof(*p->image));
    if (!p->image) {
        free(p);
        return ACCT_LIMIT;
    }
    *p->image = *v->image;
    int complete;
    rc = allowed(v, candidate, &complete);
    if (!rc)
        rc = ac_api_config_pin(v, p);
    /* Only the CLI may complete a nine-key source with the literal
     * built-in line, after the five-key candidate has matched exactly. */
    static const char line[] = AD_SECONDARY_LINE "\n";
    size_t extra = 0;
    if (!rc && normalize && complete && ad_secondary_absent(v->domain->store->dir)) {
        extra = sizeof(line) - 1;
        p->config.single_tree = 1;
        if (candidate.size > AC_LINE_BYTES - extra)
            rc = ACCT_LIMIT;
    }
    if (!rc && (extra || !same(candidate, span(&v->sources->user)))) {
        p->config.next = malloc(candidate.size + extra);
        if (!p->config.next)
            rc = ACCT_LIMIT;
        else {
            p->config.length = candidate.size + extra;
            memcpy(p->config.next, candidate.data, candidate.size);
            if (extra)
                memcpy(p->config.next + candidate.size, line, extra);
            /* Creation defaults have their own generation. Invalidate plans via
             * epoch, never change the policy version of existing accounts or
             * their failure windows for an unrelated directory/shell edit. */
            if (p->image->ids.version.epoch == UINT64_MAX)
                rc = ACCT_LIMIT;
            else
                ++p->image->ids.version.epoch;
            p->changed = AD_DEFAULTS;
            if (!rc)
                rc = ad_backup_pin(v->domain->store->dir, &p->config);
        }
    }
    if (!rc)
        rc = ac_api_view_epoch(v);
    if (rc) {
        ac_api_config_clear(&p->config);
        ac_image_clear(p->image);
        free(p->image);
        free(p);
        return rc;
    }
    p->domain = v->domain;
    p->who = v->who;
    p->id = v->id;
    p->scope = v->scope;
    p->epoch = v->summary.epoch;
    p->count = 1;
    ++v->domain->children;
    *out = p;
    return ACCT_OK;
}

acct_rc ac_api_defaults_plan(const acct_view *v, ac_span candidate, acct_plan **out)
{
    return defaults_plan(v, candidate, 0, out);
}

acct_rc ac_api_cli_defaults_plan(const acct_view *v, ac_span candidate, acct_plan **out)
{
    return defaults_plan(v, candidate, 1, out);
}
