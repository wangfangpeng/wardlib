#include "archive_path.h"
#include "archive_admin_internal.h"
#include "archive_peer_internal.h"
#include "group_cli.h"
#include "ward_common.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define S(t) ((ac_span){(t), sizeof(t) - 1})

/* Neither logical directory spelling nor any command operand is passed
 * to a filesystem API. Both roots are preselected by the HOST monitor.
 * Only the inner archive owns locks, images and operation numbers. */
typedef struct {
    ac_domain_selection selection;
    ac_archive_path_access access;
    ac_archive_home_setup setup;
    ac_archive_import_policy policy;
    ac_import_input input;
    ac_dispatch_profile profile;
    ac_creation_policy creation;
    void *context;
    acct_rc (*deliver)(void *, acct_id);
    int child, importing, relative;
    ac_cmd_tool tool;
    size_t argc;
    ac_span argv[AC_CMD_ARGS];
    char args[AC_LINE_BYTES], login[AC_LINE_BYTES], file[AC_LINE_BYTES];
    char target[AC_ID_NAME_MAX];
} operation_path;

static int same(ac_span a, ac_span b)
{
    return a.size == b.size && (!a.size || (a.data && b.data && !memcmp(a.data, b.data, a.size)));
}

static int key(ac_domain a, ac_domain b)
{
    return a.root == b.root && a.ns == b.ns && a.id == b.id;
}

static ac_path_mode selector(ac_span tool, ac_span flag)
{
    int group = same(tool, S("gpasswd"));
    if (same(flag, S("--root")) || same(flag, group ? S("-Q") : S("-R")))
        return AC_PATH_ROOT;
    if (!group && !same(tool, S("pwck")) && !same(tool, S("grpck")) &&
        (same(flag, S("--prefix")) || same(flag, S("-P"))))
        return AC_PATH_PREFIX;
    return AC_PATH_NONE;
}

/* Consume complete values before looking for another selector. In
 * particular -aU and -U may consume a token that looks like -R. */
static acct_rc split(operation_path *w, ac_span *v, size_t n)
{
    const ac_archive_path_access *a = &w->access;
    ac_span tool = v[0];
    w->argv[w->argc++] = tool;
    int options = 1, found = 0;
    for (size_t i = 1; i < n; ++i) {
        ac_span token = v[i];
        if (same(token, S("--")))
            options = 0;
        if (!options || token.size < 2 || token.data[0] != '-') {
            w->argv[w->argc++] = token;
            continue;
        }
        int long_form = token.data[1] == '-';
        size_t end = 2;
        if (long_form)
            while (end < token.size && token.data[end] != '=')
                ++end;
        if (same(tool, S("groupmod")) && same(token, S("-aU")))
            end = token.size;
        ac_span flag = {token.data, end};
        ac_path_mode mode = selector(tool, flag);
        int needs = mode ? 1 : ac_cmd_option_arity(tool, flag);
        if (w->importing && (same(flag, S("-e")) || same(flag, S("--encrypted"))))
            needs = 0;
        if (needs < 0)
            return ACCT_UNSUPPORTED;
        if (!mode)
            w->argv[w->argc++] = token;
        if (!needs) {
            if (end != token.size)
                return ACCT_FORMAT;
            continue;
        }
        ac_span value;
        if (end == token.size) {
            if (++i == n)
                return ACCT_FORMAT;
            value = v[i];
            if (!mode)
                w->argv[w->argc++] = value;
        } else {
            size_t off = end + (size_t)long_form;
            value = (ac_span){token.data + off, token.size - off};
        }
        if (!mode)
            continue;
        if (found || !value.size)
            return ACCT_FORMAT;
        if (mode != a->mode || !same(value, a->directory))
            return ACCT_DENIED;
        found = 1;
        if (!ac_account_path(value)) {
            /* Only a simple relative selector has a measured diagnostic.
             * Dot components, empty names and malformed paths are refused. */
            if (!ac_cmd_group_target(value) || value.data[0] == '-')
                return ACCT_FORMAT;
            w->relative = 1;
        }
    }
    return found ? ACCT_OK : ACCT_UNSUPPORTED;
}

static acct_rc project_import(operation_path *w, const ac_import_input *input)
{
    const ac_archive_path_access *a = &w->access;
    if (a->setup || !a->import_policy || !input || a->import_policy->count != 1)
        return ACCT_INVALID;
    if (w->argc != 2 || (!same(w->argv[1], S("-e")) && !same(w->argv[1], S("--encrypted"))))
        return ACCT_UNSUPPORTED;
    w->policy = *a->import_policy;
    ac_archive_admin_access *row = &w->policy.access[0];
    if (w->policy.day != a->day || !a->subject.size || a->subject.size > sizeof(w->target) ||
        !same(row->target, a->subject) || !key(row->key, a->roots.key) ||
        !key(row->owner.domain, row->key) || !row->owner.serial || !row->owner.account ||
        row->epoch != a->epoch || row->config != a->config || row->grant != a->roots.grant ||
        row->service != a->roots.service || row->session != a->roots.session || !row->issued ||
        w->selection.until > row->expires)
        return ACCT_DENIED;
    memcpy(w->target, row->target.data, row->target.size);
    row->target.data = w->target;
    w->input = *input;
    return ac_import_permitted(&w->profile, &w->policy, &w->input);
}

static acct_rc configuration(operation_path *w, const ac_cmd_binding *b)
{
    const ac_archive_path_access *a = &w->access;
    if (w->tool != AC_TOOL_USERADD && w->tool != AC_TOOL_GROUPADD && w->tool != AC_TOOL_USERDEL)
        return a->setup ? ACCT_INVALID : ACCT_OK;
    if (!a->setup || !w->profile.creation)
        return ACCT_INVALID;
    w->setup = *a->setup;
    ac_archive_home_setup *s = &w->setup;
    ac_creation_policy *c = &w->creation;
    if (c->login.source || !s->login_source || !s->login.data || !s->login.size ||
        s->login.size > sizeof(w->login))
        return ACCT_DENIED;
    memcpy(w->login, s->login.data, s->login.size);
    s->login.data = w->login;
    if (ac_defaults_parse(s->login, s->login_source, &c->login, NULL))
        return ACCT_FORMAT;
    if (w->tool == AC_TOOL_USERADD) {
        if (!b->no_home || !b->no_group || b->system || b->default_group)
            return ACCT_UNSUPPORTED;
        if (!a->day || a->day > INT64_MAX || !c->user_source || c->default_group || !c->file.data ||
            !c->file.size || c->file.size > sizeof(w->file))
            return ACCT_DENIED;
        w->selection.day = a->day;
        memcpy(w->file, c->file.data, c->file.size);
        c->file.data = w->file;
    }
    return ACCT_OK;
}

/* Keep syntax and permission failures separate from a missing-directory
 * diagnosis. No account, group or allocation index is read here. */
static acct_rc project(operation_path *w, const ac_import_input *input)
{
    const ac_archive_path_access *a = &w->access;
    if (w->importing)
        return project_import(w, input);
    if (a->import_policy || input)
        return ACCT_INVALID;
    ac_cmd_request r;
    ac_cmd_binding b = {0};
    ac_cmd_list list;
    ac_group_error ignored;
    acct_rc rc = ac_cmd_parse_dispatch(w->argv, w->argc, &r, w->profile.creation ? &b : NULL, &list,
                                       &ignored);
    if (rc)
        return rc;
    if (!same(a->subject, r.target))
        return ACCT_DENIED;
    if (r.sort ||
        (r.kind != AC_CMD_EDIT && r.kind != AC_CMD_CHECK_GROUPS && r.kind != AC_CMD_CHECK_USERS))
        return ACCT_UNSUPPORTED;
    w->tool = r.tool;
    if (r.tool == AC_TOOL_GPASSWD && (r.count != 1 || r.changes[0].kind != AC_GROUP_ADD_MEMBER))
        return ACCT_UNSUPPORTED;
    /* An inner primary-group edit would also require its own login source. */
    for (size_t i = 0; i < r.count; ++i)
        if (r.changes[i].kind == AC_USER_PRIMARY)
            return ACCT_UNSUPPORTED;
    rc = configuration(w, &b);
    return rc ? rc : ac_dispatch_permitted(&w->profile, &r, &b);
}

static acct_rc pin(operation_path *w, const ac_span *argv, size_t argc,
                   const ac_import_input *input)
{
    ac_archive_path_access *a = &w->access;
    acct_rc rc = ac_cmd_validate_argv(argv, argc);
    if (rc)
        return rc;
    if (!argc || a->count != argc || !same(a->tool, argv[0]) || a->outer_fd < 0 ||
        !a->outer_key.root || !a->outer_key.ns || !a->outer_key.id ||
        key(a->outer_key, a->roots.key) || a->missing > 1 || w->selection.until > a->roots.expires)
        return ACCT_DENIED;
    rc = ac_cmd_validate_argv(a->authorized, a->count);
    if (rc)
        return rc;
    ac_span v[AC_CMD_ARGS] = {0};
    size_t offset = 0;
    for (size_t i = 0; i < argc; ++i) {
        if (!same(a->authorized[i], argv[i]))
            return ACCT_DENIED;
        v[i] = (ac_span){w->args + offset, argv[i].size};
        memcpy(w->args + offset, argv[i].data, argv[i].size);
        offset += argv[i].size;
    }
    w->importing = same(v[0], S("chpasswd"));
    rc = split(w, v, argc);
    if (rc)
        return rc;
    if (w->profile.creation) {
        w->creation = *w->profile.creation;
        if (w->creation.grant != a->roots.grant)
            return ACCT_DENIED;
        w->profile.creation = &w->creation;
    }
    return project(w, input);
}

static acct_rc verify(void *context, acct_domain *d, const acct_execution *who)
{
    operation_path *w = context;
    const ac_archive_path_access *a = &w->access;
    if (acct_held(d))
        return ACCT_BUSY;
    if (a->epoch != d->tx.epoch || a->config != d->current->ids.version.config)
        return ACCT_CONFLICT;
    if (who->role != ACCT_ADMIN || who->now >= w->selection.until)
        return ACCT_DENIED;
    if (w->importing) {
        const ac_archive_admin_access *row = &w->policy.access[0];
        if (row->issued > who->now || row->expires > who->expires)
            return ACCT_DENIED;
    }
    acct_rc rc = ac_peer_outer(d, who, &a->roots, a->outer_fd, &w->child);
    if (rc)
        return rc;
    if (a->missing) {
        struct stat st;
        if (!fstatat(w->child, ".path-absent", &st, AT_SYMLINK_NOFOLLOW) || errno != ENOENT)
            return ACCT_CONFLICT;
    }
    return ACCT_OK;
}

static acct_rc begin(acct_domain *d, acct_execution *who, void *context)
{
    operation_path *w = context;
    if (d->selection)
        return ACCT_BUSY;
    acct_rc rc = verify(w, d, who);
    if (!rc)
        rc = acct_refresh(d, who, (acct_deadline){who->now, w->selection.until});
    if (!rc)
        rc = verify(w, d, who);
    if (rc)
        return rc;
    w->selection.issuer = *who;
    d->selection = &w->selection;
    return ACCT_OK;
}

/* Delivery takes place outside the domain lock. The recipient may inspect
 * or cancel this reservation, never start or substitute another operation. */
static acct_rc deliver(void *context, acct_id id)
{
    operation_path *w = context;
    w->selection.delivering = 1;
    acct_rc rc = w->deliver(w->context, id);
    w->selection.delivering = 0;
    return rc;
}

static int absent(const operation_path *w)
{
    if (w->access.mode == AC_PATH_ROOT)
        return 3;
    if (w->importing)
        return 1;
    if (w->tool == AC_TOOL_CHAGE)
        return 15;
    return w->tool == AC_TOOL_GROUPADD ? 10 : 6;
}

static acct_rc execute(operation_path *w, ac_archive_path_result *out)
{
    if (w->relative) {
        out->error = S("Expected an absolute directory selector.\n");
        out->exit_code = 3;
        return ACCT_FORMAT;
    }
    if (w->access.missing) {
        out->error = S("The selected account directory is missing.\n");
        out->exit_code = absent(w);
        return ACCT_NOT_FOUND;
    }
    ac_dispatch_profile *p = &w->profile;
    w->context = p->context;
    w->deliver = p->deliver;
    p->context = w;
    p->deliver = deliver;
    uint64_t request = w->selection.request, until = w->selection.until;
    if (w->importing) {
        ac_archive_admin_result a;
        acct_rc rc =
            ac_archive_import_run(p, &w->policy, w->argv, w->argc, &w->input, request, until, &a);
        out->edit = a.edit;
        out->notice = a.notice;
        out->exit_code = a.exit_code;
        return rc;
    }
    if (w->tool == AC_TOOL_GROUPADD || w->tool == AC_TOOL_GROUPMOD || w->tool == AC_TOOL_GROUPDEL) {
        ac_group_cli_result g;
        acct_rc rc = ac_group_cli_run(p, w->argv, w->argc, request, until, &g);
        out->edit = g.edit;
        out->error = g.error;
        out->output = g.output;
        out->exit_code = g.has_exit ? g.exit_code : -1;
        return rc;
    }
    acct_rc rc;
    if (w->tool == AC_TOOL_USERADD) {
        ac_archive_home_result h;
        rc = ac_archive_useradd(p, &w->setup, w->argv, w->argc, request, until, &h);
        out->edit = h.edit;
    } else
        rc = ac_dispatch_run(p, w->argv, w->argc, request, until, &out->edit);
    if (!rc) {
        out->exit_code = 0;
        if (w->tool == AC_TOOL_GPASSWD)
            out->output = S("Added the selected member to the group.\n");
    }
    return rc;
}

acct_rc ac_archive_path_run(const ac_dispatch_profile *profile,
                            const ac_archive_path_access *access, const ac_span *argv, size_t argc,
                            ac_import_input *input, uint64_t request, uint64_t until,
                            ac_archive_path_result *out)
{
    if (out)
        *out = (ac_archive_path_result){.exit_code = -1};
    operation_path *w = NULL;
    acct_rc rc = ACCT_INVALID;
    if (out && profile && profile->domain && access && request && until) {
        w = calloc(1, sizeof(*w));
        if (w) {
            w->child = -1;
            w->profile = *profile;
            w->access = *access;
            w->selection = (ac_domain_selection){
                .context = w, .verify = verify, .request = request, .until = until};
            rc = pin(w, argv, argc, input);
        } else
            rc = ACCT_LIMIT;
    }
    if (input)
        (void)ward_memzero(input, sizeof(*input));
    if (!rc) {
        acct_domain *d = w->profile.domain;
        rc = acct_locked(d, w, begin);
        if (!rc)
            rc = execute(w, out);
        /* Only the guard owner may pass begin(). Cleanup never needs
         * fresh authorization, a healthy checkpoint or a live outer root. */
        if (w->selection.issuer.grant)
            d->selection = NULL;
    }
    if (w) {
        if (w->child >= 0 && close(w->child) && !rc) {
            rc = ACCT_IO;
            out->exit_code = -1;
            out->output = (ac_span){0};
        }
        (void)ward_memzero(w, sizeof(*w));
        free(w);
    }
    return rc;
}
