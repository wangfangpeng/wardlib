#include "cli.h"
#include "output.h"
#include "executor.h"
#include "admin.h"
#include "api_home.h"
#include "interactive.h"
#include "failure_config.h"
#include "fail_admin.h"
#include "api_path.h"
#include "settings.h"
#include "ward_io.h"
#if ACCT_PASSWORD
#include "password.h"
#endif

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

_Static_assert(CLI_BATCH == (int)AC_API_BATCH, "batch size mismatch");

static const struct {
    const char *tool, *syntax;
} tools[] = {
    {"groupadd", "[-r | [-f] [-K KEY=VALUE]] [-g GID] [-U USERS] GROUP"},
    {"groupmod", "[-g GID] [-n NEW] [-a] [-U USERS] GROUP"},
    {"groupdel", "GROUP"},
    {"useradd",
     "[-u UID] [-g GROUP | -U | -N] [-G GROUPS] [-K KEY=VALUE] [-c TEXT] [-b BASE] [-d HOME] "
     "[-s SHELL] [-M] [-e DAY] "
     "[-f DAYS] [-r] [-m [-k /etc/LEAF]] USER | -D [-b BASE] [-e DAY] [-f DAYS] [-g "
     "GROUP] [-s "
     "SHELL]"},
    {"usermod", "[-u UID] [-g GROUP] [-l NEW] [-a|-r] [-G GROUPS] [-c TEXT] [-d HOME] [-s SHELL] "
                "[-e DAY] [-f DAYS] "
                "USER | (-L|-U) USER | -m -d /home/LEAF USER"},
    {"userdel", "[-r] USER"},
    {"chage", "[-l [-i] | [-d DAY] [-m MIN] [-M MAX] [-W WARN] [-I INACTIVE] [-E EXPIRE]] USER"},
#if ACCT_PASSWORD
    {"chpasswd", "[-e | -c METHOD [-s ROUNDS]]"},
#else
    {"chpasswd", "(credential updates unavailable)"},
#endif
#if ACCT_CORE
    {"faillock", "--user NAME [--reset]"},
#else
    {"faillock", "[--user NAME] [--reset] [--dir /etc/ward/faillock] "
                 "[--conf /etc/security/faillock.conf]\n"
                 "Omitting --user selects all synthetic records in this workspace."},
#endif
#if !ACCT_CORE
#if ACCT_GSHADOW
    {"gpasswd", "(-a USER | -d USER | -M USERS | -A ADMINS | -r | -R) GROUP"},
#else
    {"gpasswd", "(-a USER | -d USER | -M USERS) GROUP"},
#endif
    {"pwck", "[-q] [-r [candidate/passwd candidate/shadow]] | -s\n"
             "Default check is read-only. No repair. -s sorts the active workspace."},
    {"grpck", "[-S] [-r [candidate/group"
#if ACCT_GSHADOW
              " candidate/gshadow"
#endif
              "]] | -s\n"
              "Default check is read-only. No repair. -s sorts the active workspace."},
#endif
};

static int report(int code)
{
    const char *reason;
    switch (code) {
    case 2:
        reason = "Invalid arguments or unsupported operation.";
        break;
    case 3:
        reason = "Numeric group name rejected.";
        break;
    case 4:
        reason = "ID unavailable or outside the workspace range.";
        break;
    case 6:
        reason = "User or group unavailable for this identity range.";
        break;
    case 8:
        reason = "Group is still a primary group.";
        break;
    case 9:
        reason = "Name already in use.";
        break;
    case 10:
        reason = "Group member not found.";
        break;
    case 12:
        reason = "Account not committed. Home directory checks or authorization failed.";
        break;
    default:
        reason = "Workspace or transaction check failed.";
        break;
    }
    fputs(reason, stderr);
    fputc('\n', stderr);
    return code;
}

/* Only cli_main, after matching the fixed tool table, requests the ordinary
 * administrator's bounded diagnostics. Private/delegated calls never do. */
static int detail_report(const char *tool, const cli_error_info *issue, int code)
{
    switch (issue->cause) {
    case CLI_GROUP_DUPLICATE:
        cli_message(stderr, "%s: group '%s' already exists\n", tool, issue->name);
        break;
    case CLI_GROUP_MISSING:
        cli_message(stderr, "%s: group '%s' does not exist\n", tool, issue->name);
        break;
    case CLI_GROUP_MEMBER:
        cli_message(stderr, "Invalid member username %s\n", issue->name);
        break;
    case CLI_GROUP_OCCUPIED:
        cli_message(stderr, "%s: GID '%" PRIu64 "' already exists\n", tool, issue->gid);
        break;
    case CLI_GROUP_EXHAUSTED:
        fputs("groupadd: Can't get unique GID (no more available GIDs)\n", stderr);
        break;
    case CLI_BAD_KEY_PAIR:
        cli_message(stderr, "%s: -K requires KEY=VALUE\n", tool);
        break;
    case CLI_BAD_INACTIVE:
        cli_message(stderr, "%s: invalid numeric argument '%s'\n", tool, issue->name);
        break;
    case CLI_BAD_SHELL:
        if (*issue->name)
            cli_message(stderr, "%s: invalid shell '%s'\n", tool, issue->name);
        else
            cli_message(stderr, "%s: invalid shell\n", tool);
        break;
    case CLI_BAD_HOME:
        cli_message(stderr, "useradd: invalid base directory '%s'\n", issue->name);
        break;
    case CLI_HOME_PARENT:
        fputs("useradd: home parent missing, account not committed.\n", stderr);
        break;
    case CLI_HOME_UNAVAILABLE:
        fputs("useradd: home parent unavailable, account not committed.\n", stderr);
        break;
    case CLI_HOME_TEMPLATE:
        fputs("useradd: template missing, account not committed.\n", stderr);
        break;
    case CLI_HOME_TAKEN:
        fputs("useradd: target occupied, account not committed.\n", stderr);
        break;
    case CLI_BAD_DATE:
        cli_message(stderr, "%s: invalid date '%s'\n", tool, issue->name);
        break;
    case CLI_BAD_FIELD:
        cli_message(stderr, "%s: invalid %s\n", tool,
                    !strcmp(tool, "useradd") ? "comment" : "field");
        break;
    case CLI_MISSING_ACCOUNT:
        cli_message(stderr, "%s: user '%s' does not exist\n", tool, issue->name);
        break;
    case CLI_DUPLICATE_USER:
        cli_message(stderr, "%s: user '%s' already exists\n", tool, issue->name);
        break;
    case CLI_UID_OCCUPIED:
        if (!strcmp(tool, "useradd"))
            cli_message(stderr, "useradd: UID %" PRIu64 " is not unique\n", issue->gid);
        else
            cli_message(stderr, "usermod: UID '%" PRIu64 "' already exists\n", issue->gid);
        break;
    case CLI_MISSING_MEMBER:
        cli_message(stderr, "gpasswd: user '%s' does not exist\n", issue->name);
        break;
    case CLI_NOT_MEMBER:
        cli_message(stderr, "gpasswd: user '%s' is not a member of '%s'\n", issue->name,
                    issue->group);
        break;
    case CLI_NO_TTY:
        fputs("gpasswd: Not a tty\n", stderr);
        break;
    case CLI_HELP_ONLY:
        break;
    case CLI_USAGE_GROUP:
        fputs("useradd: options -U and -N conflict\n", stderr);
        break;
    case CLI_USAGE_HOME:
        fputs("useradd: options -m and -M conflict\n", stderr);
        break;
    case CLI_RELATIVE_HOME:
        fputs(!strcmp(tool, "usermod") ? "usermod: homedir must be an absolute path\n"
                                       : "useradd: invalid home directory\n",
              stderr);
        break;
    case CLI_USAGE_NONE:
        fputs("usermod: no options\n", stderr);
        break;
    case CLI_USAGE_APPEND:
    case CLI_USAGE_REMOVE:
        cli_message(stderr, "usermod: -%s flag is only allowed with the -G flag\n",
                    issue->cause == CLI_USAGE_APPEND ? "a" : "r");
        break;
    case CLI_MISSING_TARGET:
        cli_message(stderr, "gpasswd: group '%s' does not exist in /etc/group\n", issue->name);
        break;
    case CLI_MISSING_AGE:
        cli_message(stderr, "chage: user '%s' does not exist in /etc/passwd\n", issue->name);
        break;
    case CLI_ERROR_NONE:
        return report(code);
    }
    return code;
}

int cli_home_path(ac_span value, int skel)
{
    return ac_api_home_path(value, skel);
}

int cli_read_days(ac_span value, int64_t *out)
{
    int64_t n = 0;
    for (size_t i = 0; i < value.size; ++i) {
        int digit = value.data[i] - '0';
        if (digit < 0 || digit > 9 || n > (INT64_MAX - digit) / 10)
            return 1;
        n = n * 10 + digit;
    }
    *out = value.size ? n : -1;
    return 0;
}

static int check_age(const acct_view *view, const cli_request *request)
{
    ac_span fields[6] = {0};
    int create = 0, changed = 0;
    for (size_t i = 0; i < request->count; ++i) {
        create |= request->changes[i].kind == AC_USER_CREATE;
        changed |= request->changes[i].kind == AC_USER_AGE;
    }
    if (!changed && request->mode != CLI_AGE)
        return 0;
    if (!create && ac_api_age(view, request->target, fields) != ACCT_OK)
        return 1;
    for (size_t i = 0; i < request->count; ++i) {
        const ac_change *c = &request->changes[i];
        if (c->kind == AC_USER_AGE)
            fields[c->field - 3] = c->value;
    }
    int64_t days[6];
    for (size_t i = 0; i < 6; ++i)
        if (cli_read_days(fields[i], &days[i]))
            return 1;
    if (cli_age_validate(days))
        return 2;
    if (request->mode == CLI_AGE) {
        char text[CLI_AGE_TEXT_CAP];
        size_t n = 0;
        if (cli_age_display(days, request->iso, text, sizeof(text), &n) ||
            fwrite(text, 1, n, stdout) != n || fflush(stdout))
            return 1;
    }
    return 0;
}

int cli_uncertain(const acct_id *id)
{
    fputs("Unconfirmed operation. Retain the original ID for lookup, do not resubmit: ", stderr);
    (void)cli_print_id(stderr, id);
    fputc('\n', stderr);
    return 1;
}

static int commit(acct_domain *domain, const acct_actor *actor, const cli_request *request,
                  uint64_t expected, uint64_t generation, cli_error_info *issue)
{
    ac_api_home_note note = AC_API_HOME_GENERIC;
    int defaults = request->mode == CLI_EDIT_DEFAULTS;
    acct_scope scope = {.until = actor->expires, .mask = defaults ? AC_API_DEFAULTS : 0};
    switch (request->home_op) {
    case CLI_HOME_CREATE:
        scope.mask |= AC_API_HOME;
        break;
    case CLI_HOME_MOVE:
        scope.mask |= AC_API_MOVE;
        break;
    case CLI_HOME_REMOVE:
        scope.mask |= AC_API_REMOVE;
        break;
    case CLI_HOME_NONE:
        break;
    }
    if (ward_rand_bytes(&scope.request, sizeof(scope.request)) != WARD_OK || !scope.request)
        return 1;
    if (request->system_force)
        scope.mask = AC_API_SYSTEM_FORCE;
    else
        for (size_t i = 0; i < request->count; ++i)
            scope.mask |= AC_API_BIT(request->changes[i].kind);

    acct_query query = {0};
    if (request->no_log_init)
        scope.mask |= AC_API_NO_LOG;
    if (acct_issue_op(domain, actor, &scope, &query.id) != ACCT_OK)
        return 1;
    acct_result result = {0};
    if (acct_lookup(domain, actor, &query.id, &result) != ACCT_OK || result.phase != ACCT_RESERVED)
        return cli_uncertain(&query.id);

    /* Resolve names and automatic IDs only against the exact epoch used by
     * the parser. A concurrent edit requires a fresh user decision. */
    acct_plan *plan = NULL;
    acct_view *view = NULL;
    acct_summary live = {0};
    acct_intent intent = {
        .id = query.id, .epoch = expected, .changes = request->changes, .count = request->count};
    acct_rc prepared = ACCT_CONFLICT;
    if (acct_snapshot(domain, actor, &query, &view) == ACCT_OK &&
        acct_status(view, &live) == ACCT_OK && live.epoch == expected &&
        cli_same_settings(view, generation)) {
        if (request->system_force)
            prepared =
                ac_api_force_prepare(domain, actor, view, &intent, request->requested_gid, &plan);
        else if (defaults)
            prepared = ac_api_cli_defaults_plan(view, request->rendered, &plan);
        else if (request->home_op == CLI_HOME_CREATE)
            prepared = ac_api_prepare_home_note(domain, actor, view, &intent, request->skel, &plan,
                                                issue ? &note : NULL);
        else
            prepared = acct_prepare(domain, actor, view, &intent, &plan);
    }
    acct_view_drop(&view);
    if (prepared != ACCT_OK) {
        acct_plan_drop(&plan);
        if (acct_cancel_op(domain, actor, &query.id, &result) != ACCT_OK ||
            result.phase != ACCT_OLD)
            return cli_uncertain(&query.id);
        /* A detail only describes the rejected plan. Never probe the paths
         * again or diagnose a cancellation that cannot be confirmed. */
        if (issue && prepared == ACCT_DENIED && note != AC_API_HOME_GENERIC) {
            acct_summary summary = {0};
            if (acct_snapshot(domain, actor, &(acct_query){0}, &view) == ACCT_OK &&
                acct_status(view, &summary) == ACCT_OK && summary.epoch == expected &&
                cli_same_settings(view, generation)) {
                if (note == AC_API_HOME_PARENT_MISSING)
                    issue->cause = CLI_HOME_PARENT;
                else if (note == AC_API_HOME_TEMPLATE_MISSING)
                    issue->cause = CLI_HOME_TEMPLATE;
                else if (note == AC_API_HOME_OCCUPIED)
                    issue->cause = CLI_HOME_TAKEN;
            }
            acct_view_drop(&view);
        }
        return request->home_op && prepared == ACCT_DENIED ? 12 : 1;
    }
    int unchanged = ac_api_plan_unchanged(plan);
    acct_rc rc = acct_apply(domain, actor, &plan, &result);
    if (rc != ACCT_OK || result.phase != (unchanged ? ACCT_OLD : ACCT_NEW))
        return cli_uncertain(&query.id);
    if (issue && unchanged && request->count == 1 &&
        (request->changes[0].kind == AC_USER_SHELL ||
         (request->home_op == CLI_HOME_MOVE && request->changes[0].kind == AC_USER_HOME)))
        fputs("usermod: no changes\n", stdout);
    return 0;
}

int cli_commit(acct_domain *domain, const acct_actor *actor, const cli_request *request,
               uint64_t expected, uint64_t generation)
{
    return commit(domain, actor, request, expected, generation, NULL);
}

/* Only attach details to a rejected, unambiguous spelling. The original
 * parser owns all acceptance decisions. A raw path, field or free-form
 * argument must never be copied into the diagnostic. */
static int option_is(const char *s, const char *short_name, const char *long_name)
{
    return !strcmp(s, short_name) || !strcmp(s, long_name);
}

static void rejected_detail(const char *tool, char *const *args, size_t n, cli_error_info *issue)
{
    if (!n || n > 3 || issue->cause != CLI_ERROR_NONE)
        return;
    const char *target = args[n - 1];
    ac_span name = {target, strlen(target)};
    if (!strcmp(tool, "useradd") && option_is(args[0], "-D", "--defaults") &&
        ((n == 2 && option_is(args[1], "-m", "--create-home")) ||
         (n == 3 && option_is(args[1], "-u", "--uid") && *target &&
          strspn(target, "0123456789") == name.size))) {
        issue->cause = CLI_HELP_ONLY;
    } else if (!cli_allowed_operand(name) || !strcmp(target, "root")) {
        return;
    } else if (n == 3 && !strcmp(tool, "groupadd") && option_is(args[0], "-K", "--key") &&
               *args[1] && args[1][0] != '-' && !strchr(args[1], '=')) {
        issue->cause = CLI_BAD_KEY_PAIR;
        return;
    } else if (n == 3 && *args[1] && args[1][0] != '/' && args[1][0] != '-' &&
               ((!strcmp(tool, "useradd") && option_is(args[0], "-d", "--home-dir")) ||
                (!strcmp(tool, "usermod") && option_is(args[0], "-d", "--home")))) {
        issue->cause = CLI_RELATIVE_HOME;
        return;
    } else if (!strcmp(tool, "useradd") && n == 3 &&
               ((option_is(args[0], "-m", "--create-home") &&
                 option_is(args[1], "-M", "--no-create-home")) ||
                (option_is(args[1], "-m", "--create-home") &&
                 option_is(args[0], "-M", "--no-create-home")))) {
        issue->cause = CLI_USAGE_HOME;
    } else if (!strcmp(tool, "chage") && n == 3) {
        ac_span value = {args[1], strlen(args[1])};
        if (value.size >= sizeof(issue->name) || !cli_bad_age_word(value))
            return;
        if (option_is(args[0], "-d", "--lastday") || option_is(args[0], "-E", "--expiredate"))
            issue->cause = CLI_BAD_DATE;
        else if (option_is(args[0], "-I", "--inactive") || option_is(args[0], "-m", "--mindays") ||
                 option_is(args[0], "-M", "--maxdays") || option_is(args[0], "-W", "--warndays"))
            issue->cause = CLI_BAD_INACTIVE;
        else
            return;
        memcpy(issue->name, value.data, value.size + 1);
    } else if (!strcmp(tool, "usermod")) {
        if (n == 1)
            issue->cause = CLI_USAGE_NONE;
        else if (n == 2 && option_is(args[0], "-a", "--append"))
            issue->cause = CLI_USAGE_APPEND;
        else if (n == 2 && option_is(args[0], "-r", "--remove"))
            issue->cause = CLI_USAGE_REMOVE;
    } else if (!strcmp(tool, "useradd") && n == 3 &&
               ((option_is(args[0], "-U", "--user-group") &&
                 option_is(args[1], "-N", "--no-user-group")) ||
                (option_is(args[1], "-U", "--user-group") &&
                 option_is(args[0], "-N", "--no-user-group")))) {
        issue->cause = CLI_USAGE_GROUP;
    }
    issue->usage = issue->cause != CLI_ERROR_NONE;
}

static int execute(acct_domain *domain, const acct_actor *actor, const char *tool, int prefix,
                   char *const *args, size_t n, cli_error_info *issue)
{
    if (!domain || !actor || !tool || (!args && n))
        return 2;
    if (actor->role == ACCT_GROUP_ADMIN)
        return !prefix && !strcmp(tool, "gpasswd") ? cli_delegate(domain, actor, args, n) : 2;
    if (actor->role == ACCT_SELF_AGE)
        return !prefix && !strcmp(tool, "chage") ? cli_self_age(domain, actor, args, n) : 2;
    if (actor->allowed == AC_API_SYSTEM_FORCE)
        return !prefix && !strcmp(tool, "groupadd") ? cli_system_force(domain, actor, args, n) : 2;
    int admin = cli_admin(domain, actor, tool, args, n);
    if (admin >= 0)
        return admin;
    int ordinary =
        issue && !prefix && actor->role == ACCT_ADMIN && actor->allowed == AC_API_COMMANDS;
    int useradd = !strcmp(tool, "useradd");
    int dialog = !strcmp(tool, "chage") && n == 1 && args[0][0] != '-';
    int defaults = useradd && n && (!strcmp(args[0], "-D") || !strcmp(args[0], "--defaults"));
    char *text = defaults ? malloc(AC_LINE_BYTES) : NULL;
    if (defaults && !text)
        return 1;
    acct_query query = {0};
    acct_view *view = NULL;
    acct_summary summary = {0};
    ac_scratch index;
    cli_config cfg;
    cli_request request = {0};
    int code = 1;
    if (acct_snapshot(domain, actor, &query, &view) == ACCT_OK &&
        acct_status(view, &summary) == ACCT_OK && ac_api_read_index(view, &index) == ACCT_OK &&
        !cli_settings(view, useradd ? &index : NULL, &cfg)) {
        cfg.allow_same_login =
            actor->role == ACCT_ADMIN && (actor->allowed & AC_API_BIT(AC_USER_NAME));
        cfg.allow_no_log = useradd && !defaults && !prefix && (actor->allowed & AC_API_NO_LOG);
        if (defaults)
            code = cli_defaults(&cfg, args, n, text, &request);
        else if (dialog)
            code = cli_age_dialog(view, &index, &cfg, args[0], &request);
        else
            code = cli_parse(tool, args, n, &index, &cfg, &request);
        /* Unlike request.issue below, the read-only classifier rechecks
         * the caller, deadline, epoch, configuration and second source
         * while the parent handles are still pinned. It verifies the same
         * observation after the final callback. Do not sample again after
         * closing those handles or issue an operation on this path. */
        if (ordinary && useradd && code == 2 && request.rejected_home.size &&
            !check_age(view, &request)) {
            ac_api_home_note reason =
                ac_api_home_parent_check(view, request.target, request.rejected_home, request.skel);
            if (reason == AC_API_HOME_PARENT_MISSING || reason == AC_API_HOME_PARENT_UNAVAILABLE) {
                issue->cause =
                    reason == AC_API_HOME_PARENT_MISSING ? CLI_HOME_PARENT : CLI_HOME_UNAVAILABLE;
                code = 12;
            }
        }
        if (!code && !prefix && request.home_op == CLI_HOME_CREATE &&
            cfg.user.lines[AC_UD_USRSKEL] &&
            !ac_api_single_template(view, cfg.user.lines[AC_UD_USRSKEL])) {
            fputs("USRSKEL delivery is unavailable in this workspace.\n", stderr);
            code = 2;
        }
        if (code == 6 && (dialog || (ordinary && request.mode == CLI_AGE)) &&
            cli_allowed_operand(request.target) &&
            request.target.size < sizeof(request.issue.name)) {
            memcpy(request.issue.name, request.target.data, request.target.size);
            request.issue.name[request.target.size] = '\0';
            request.issue.cause = CLI_MISSING_AGE;
            code = 1;
        }
        if (ordinary && !dialog && code == 2) {
            if (!strcmp(tool, "gpasswd") && n == 1 && request.issue.cause == CLI_ERROR_NONE &&
                strcmp(args[0], "root") &&
                cli_allowed_operand((ac_span){args[0], strlen(args[0])}) && !isatty(STDIN_FILENO)) {
                request.issue.cause = CLI_NO_TTY;
                code = 1;
            } else {
                rejected_detail(tool, args, n, &request.issue);
                if (request.issue.cause == CLI_RELATIVE_HOME ||
                    request.issue.cause == CLI_BAD_KEY_PAIR)
                    code = 3;
            }
        }
        if (!code && request.mode == CLI_CHECK) {
            acct_issues issues;
            code = acct_verify(view, &issues) != ACCT_OK;
        } else if (!code && !defaults) {
            code = check_age(view, &request);
            if (dialog && code)
                code = 1;
        }
    }
    acct_view_drop(&view);
    /* The prefix anchors account files, not a home-delivery parent. */
    if (!code && prefix && request.home_op)
        code = 2;
    int detail = code && ordinary && request.issue.cause != CLI_ERROR_NONE &&
                 (useradd || !strcmp(tool, "groupadd") || !strcmp(tool, "groupmod") ||
                  !strcmp(tool, "groupdel") || !strcmp(tool, "usermod") ||
                  !strcmp(tool, "gpasswd") || !strcmp(tool, "userdel") || !strcmp(tool, "chage"));
    if (detail || (!code && (request.mode == CLI_UNCHANGED || request.mode == CLI_SHOW_DEFAULTS))) {
        /* No reservation. Reconfirm the generation of both inputs and
         * authorization before returning a no-op or printing defaults. */
        acct_summary current = {0};
        int stale = acct_snapshot(domain, actor, &query, &view) != ACCT_OK ||
                    acct_status(view, &current) != ACCT_OK || current.epoch != summary.epoch ||
                    !cli_same_settings(view, cfg.generation);
        acct_view_drop(&view);
        if (stale)
            code = 1;
        else if (detail)
            *issue = request.issue;
        else if (ordinary && request.mode == CLI_UNCHANGED && !strcmp(tool, "usermod"))
            fputs("usermod: no changes\n", stdout);
        else if (defaults)
            code = fwrite(text, 1, request.rendered.size, stdout) != request.rendered.size ||
                   fflush(stdout);
    } else if (!code && (request.mode == CLI_EDIT || request.mode == CLI_EDIT_DEFAULTS)) {
        code = commit(domain, actor, &request, summary.epoch, cfg.generation,
                      ordinary && (useradd || !strcmp(tool, "usermod")) ? issue : NULL);
        /* Only announce a confirmed edit from the ordinary command. The
         * private and delegated executors never publish the request. */
        if (!code && ordinary && !strcmp(tool, "gpasswd") && request.count == 1) {
            const ac_change *c = &request.changes[0];
            if ((c->kind == AC_GROUP_ADD_MEMBER || c->kind == AC_GROUP_REMOVE_MEMBER) &&
                c->value.size < sizeof(issue->name) && request.target.size < sizeof(issue->name) &&
                cli_allowed_operand(c->value) && cli_allowed_operand(request.target)) {
                const char *format = c->kind == AC_GROUP_ADD_MEMBER
                                         ? "Adding user %.*s to group %.*s\n"
                                         : "Removing user %.*s from group %.*s\n";
                cli_message(stdout, format, (int)c->value.size, c->value.data,
                            (int)request.target.size, request.target.data);
            }
        }
    }
    free(text);
    return code;
}

int cli_execute(acct_domain *domain, const acct_actor *actor, const char *tool, int prefix,
                char *const *args, size_t n)
{
    return execute(domain, actor, tool, prefix, args, n, NULL);
}

static int help_flag(const char *value)
{
    return !strcmp(value, "--help") || !strcmp(value, "-h");
}

static int append_flag(const char *value)
{
    return !strcmp(value, "--append") || !strcmp(value, "-a");
}

/* AG-04. With a target, only the two observed groupmod spellings t14
 * and t15 are help. In particular, -U consumes its own operand. */
static int usage(const char *tool, int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "--workspace")) {
        if (!argv[2][0] || !strcmp(argv[2], "--workspace"))
            return 0;
        argc -= 2;
        argv += 2;
    }
    if (argc == 2)
        return help_flag(argv[1]);
    if (strcmp(tool, "groupmod"))
        return 0;
    if (argc == 3 && ((help_flag(argv[1]) && append_flag(argv[2])) ||
                      (append_flag(argv[1]) && help_flag(argv[2]))))
        return 1;
    if ((argc == 3 && !strcmp(argv[1], "--help")) ||
        (argc == 4 && !strcmp(argv[1], "-a") && !strcmp(argv[2], "-h"))) {
        const char *name = argv[argc - 1];
        return cli_allowed_operand((ac_span){name, strlen(name)});
    }
    return 0;
}

static int prefix_code(const char *tool)
{
    if (!strcmp(tool, "chage"))
        return 15;
    if (!strcmp(tool, "groupadd"))
        return 10;
    if (!strcmp(tool, "groupdel") || !strcmp(tool, "groupmod") || !strcmp(tool, "useradd") ||
        !strcmp(tool, "usermod") || !strcmp(tool, "userdel"))
        return 6;
    return 0;
}

/* AG-09 p08 and the equivalent long spellings: a single relative leaf
 * followed by one valid groupadd operand is a value error. This is only
 * a diagnostic. Never resolve the rejected selector or open a workspace. */
static int invalid_prefix(const char *tool, const char *value, int remaining, const char *target)
{
    if (remaining == 1 && !strcmp(tool, "groupadd") &&
        cli_allowed_operand((ac_span){value, strlen(value)}) &&
        cli_allowed_operand((ac_span){target, strlen(target)}) && strcmp(target, "root") &&
        target[strspn(target, "0123456789")]) {
        fputs("Invalid account or option value.\n", stderr);
        return 3;
    }
    return report(2);
}

/* Describe only features of the selected preview. The same renderer
 * supplies both help on stdout and supplementary usage on stderr. */
static const char *options(const char *tool)
{
    if (!strcmp(tool, "chage"))
        return "  -l, --list                 Read aging fields; -i, --iso8601 selects ISO dates\n"
               "  -d, --lastday DAY          Set the last change day\n"
               "  -E, --expiredate DAY       Set the account end date\n"
               "  -m, --mindays DAYS         Set the minimum interval\n"
               "  -M, --maxdays DAYS         Set the maximum interval\n"
               "  -I, --inactive DAYS        Set the grace period\n"
               "  -W, --warndays DAYS        Set the warning period\n"
               "With just USER, answer all six prompts. Blank lines keep current values.\n";
    if (!strcmp(tool, "chpasswd"))
        return "  -e, --encrypted            Request an authorized encoded import\n"
               "  -c, --crypt-method METHOD  SHA256 or SHA512, empty stream only\n"
               "  -s, --sha-rounds ROUNDS    Requires -c and decimal 1000 to 999999999\n"
               "No plaintext updates. Empty input without -e makes no changes.\n";
    if (!strcmp(tool, "useradd"))
        return "  -D, --defaults             Show defaults or edit -b, -e, -f, -g and -s\n"
               "  -u, --uid UID              Select an unused identifier\n"
               "  -g, --gid GROUP            Select an existing primary group\n"
               "  -G, --groups LIST          Set supplementary groups\n"
               "  -U, --user-group           Create a private group\n"
               "  -N, --no-user-group        Use an existing group\n"
               "  -r, --system               Use the synthetic system range\n"
               "  -b, --base-dir BASE        Select the parent directory\n"
               "  -d, --home-dir HOME        Set the home field\n"
               "  -m, --create-home          Create a managed home\n"
               "  -M, --no-create-home       Skip directory creation\n"
               "  -k, --skel /etc/LEAF       Select a workspace template with -m\n"
               "  -s, --shell SHELL          Set the shell field\n"
               "  -c, --comment TEXT         Set the comment field\n"
               "  -e, --expiredate DAY       Set the account end date\n"
               "  -f, --inactive DAYS        Set the grace period\n"
               "  -K, --key KEY=VALUE        Override a supported range or age setting\n"
               "For -m, prepare home and etc/LEAF in the workspace (0700). For -D edits,\n"
               "prepare default (0700). Explicit defaults require LOG_INIT=no for creation.\n"
               "No mail or login-record service. -l requires separate authorization.\n";
    if (!strcmp(tool, "usermod"))
        return "  -l, --login NEW            Rename the user and update group lists\n"
               "  -u, --uid UID              Select an unused identifier\n"
               "  -g, --gid GROUP            Change the primary group\n"
               "  -G, --groups LIST          Replace supplementary groups\n"
               "  -a, --append               Add the groups specified by -G\n"
               "  -r, --remove               Remove the groups specified by -G\n"
               "  -d, --home HOME            Set the home field\n"
               "  -m, --move-home            Move a managed home with -d\n"
               "  -s, --shell SHELL          Set the shell field\n"
               "  -c, --comment TEXT         Set the comment field\n"
               "  -e, --expiredate DAY       Set the account end date\n"
               "  -f, --inactive DAYS        Set the grace period\n"
               "  -L, --lock                 Set the administrative lock marker\n"
               "  -U, --unlock               Remove a reversible marker\n";
    if (!strcmp(tool, "userdel"))
        return "  -r, --remove               Quarantine an unchanged managed home\n"
               "Without -r, remove the account and leave the directory in place.\n";
    if (!strcmp(tool, "gpasswd"))
        return "  -a, --add USER             Add one member\n"
               "  -d, --delete USER          Remove one member\n"
               "  -M, --members LIST         Replace members with the listed users\n"
#if ACCT_GSHADOW
               "  -A, --administrators LIST  Replace group administrators\n"
               "  -r, --remove-password      Clear the synthetic group marker\n"
               "  -R, --restrict             Reinstate the restriction marker\n"
#endif
               "Interactive group passwords are unavailable.\n";
    if (!strcmp(tool, "pwck"))
        return "  -q, --quiet                Suppress unknown-setting warnings\n"
               "  -r, --read-only            Check active files or the named candidate pair\n"
               "  -s, --sort                 Sort active rows by UID\n";
    if (!strcmp(tool, "grpck"))
        return "  -S, --silence-warnings     Suppress unknown-setting warnings\n"
               "  -r, --read-only            Check active files or named candidates\n"
               "  -s, --sort                 Sort active rows by GID\n";
    if (!strcmp(tool, "faillock"))
        return "  --user=NAME                Request the workspace status summary\n";
    return "IDs 1000-60000, synthetic system IDs 995-999. No system force or system range "
           "override.\n";
}

static int show_usage(FILE *stream, size_t pos)
{
    const char *tool = tools[pos].tool;
    int prefix = prefix_code(tool);
    return cli_message(stream, "Usage: %s --workspace DIR %s", tool, prefix ? "[-P /image] " : "") <
               0 ||
           fputs(tools[pos].syntax, stream) < 0 ||
           fputs("\n\nOptions:\n  -h, --help                 Show this usage and exit\n", stream) <
               0 ||
           (prefix && fputs("  -P, --prefix /image        Use the prepared inner workspace; no "
                            "directory actions\n",
                            stream) < 0) ||
           fputs(options(tool), stream) < 0 ||
           cli_message(
               stream,
               "\nPrivate synthetic workspace only. Owner mode 0700, simulated administrator.\n"
               "Profile %s, gshadow %s. After an uncertain update, query the original ID.\n",
               ACCT_CORE ? "core" : "standard", ACCT_GSHADOW ? "on" : "off") < 0 ||
           fflush(stream) != 0;
}

int cli_main(int argc, char **argv)
{
    if (argc < 1 || !argv || !argv[0])
        return report(2);
    const char *base = strrchr(argv[0], '/');
    const char *tool = base ? base + 1 : argv[0];
    size_t pos = 0, count = sizeof(tools) / sizeof(tools[0]);
    while (pos < count && strcmp(tool, tools[pos].tool))
        ++pos;
    if (pos == count)
        return report(2);
    if (usage(tool, argc, argv))
        return show_usage(stdout, pos);
    if (argc < 3 || strcmp(argv[1], "--workspace") || !argv[2][0] ||
        !strcmp(argv[2], "--workspace"))
        return report(2);
    for (int i = 3; i < argc; ++i)
        if (!strcmp(argv[i], "--workspace"))
            return report(2);
    /* Consume only the leading selector. A later option value may have
     * exactly this spelling and must reach the ordinary parser unchanged. */
    int prefix_args = 0;
    const char *selector = NULL;
    if (argc > 3 && (!strcmp(argv[3], "-P") || !strcmp(argv[3], "--prefix"))) {
        if (argc < 5)
            return report(2);
        selector = argv[4];
        prefix_args = 2;
    } else if (argc > 3 && !strncmp(argv[3], "--prefix=", sizeof("--prefix=") - 1)) {
        selector = argv[3] + sizeof("--prefix=") - 1;
        prefix_args = 1;
    }
    int prefix = prefix_args != 0;
    if (prefix && (!prefix_code(tool) || argc <= 3 + prefix_args))
        return report(2);
    if (prefix && strcmp(selector, "/image"))
        return invalid_prefix(tool, selector, argc - 3 - prefix_args, argv[3 + prefix_args]);
    /* Failure accounting, migration and maintenance each use their own
     * provider or policy. They do not read the optional creation defaults. */
    int password = !strcmp(tool, "chpasswd");
#if !ACCT_PASSWORD
    if (password)
        return report(2);
#endif
    int accounting = !strcmp(tool, "faillock");
    if (!password && !accounting && argc == 3 && strcmp(tool, "pwck") && strcmp(tool, "grpck"))
        return report(2);
    time_t now = time(NULL);
    if (now <= 0)
        return report(1);
    acct_actor actor = {.grant = 1,
                        .session = 1,
                        .service = 1,
                        .now = (uint64_t)now,
                        .expires = (uint64_t)now + 300,
                        .allowed = password ? AC_API_IMPORT : AC_API_COMMANDS,
                        .role = ACCT_ADMIN};
    int fd = ac_api_workspace(argv[2]);
    if (fd < 0)
        return report(1);
    if (prefix) {
        int missing = 0;
        int inner = ac_api_prefix(fd, &missing);
        int closed = close(fd);
        if (inner < 0 && !closed && missing) {
            fputs("Workspace prefix unavailable.\n", stderr);
            return prefix_code(tool);
        }
        if (inner < 0 || closed) {
            if (inner >= 0)
                close(inner);
            return report(1);
        }
        fd = inner;
        argc -= prefix_args;
        argv += prefix_args;
    }
    acct_config cfg = {.fd = fd,
                       .gshadow = ACCT_GSHADOW,
                       .context = &actor,
                       .current = cli_current,
                       .retention = 86400,
                       .recipients = 1};
    if (accounting) {
        int code = cli_fail_admin(&cfg, &actor, argv + 3, (size_t)argc - 3);
        if (close(fd) && !code)
            code = 1;
        if (code == CLI_FAIL_REPORTED)
            return 1;
        /* Linux-PAM reports an unknown target as failure (1). Keep
         * the fallback private when no bounded diagnostic was emitted. */
        if (code == 6) {
            fputs("faillock: account unavailable.\n", stderr);
            return 1;
        }
        return code ? report(code) : 0;
    }
    acct_domain *domain = NULL;
    acct_rc rc = acct_open(&cfg, &domain);
    int code = close(fd) || rc != ACCT_OK;
#if ACCT_PASSWORD
    if (!code && password) {
        code = cli_password(domain, &actor, argv + 3, (size_t)argc - 3);
        acct_close(&domain);
        if (code == CLI_BATCH_USAGE) {
            (void)show_usage(stderr, pos);
            return 2;
        }
        return code;
    }
#endif
    cli_error_info issue = {0};
    if (!code)
        code = execute(domain, &actor, tools[pos].tool, prefix, argv + 3, (size_t)argc - 3, &issue);
    acct_close(&domain);
    if (code == 3 && issue.cause == CLI_ERROR_NONE &&
        (!strcmp(tool, "useradd") || !strcmp(tool, "usermod") || !strcmp(tool, "gpasswd"))) {
        int defaults = !strcmp(tool, "useradd") && argc > 3 &&
                       (!strcmp(argv[3], "-D") || !strcmp(argv[3], "--defaults"));
        fputs(defaults ? "Invalid defaults value.\n" : "Invalid account or option value.\n",
              stderr);
        return 3;
    }
    if (code == CLI_CHECK_UNAVAILABLE || code == CLI_CHECK_INVALID)
        return code == CLI_CHECK_UNAVAILABLE ? 1 : 2;
    if (!code)
        return 0;
    int status = detail_report(tools[pos].tool, &issue, code);
    if (issue.usage)
        (void)show_usage(stderr, pos);
    return status;
}
