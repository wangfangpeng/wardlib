#include "cli.h"
#include "admin.h"
#include "failure_config.h"
#include "api_path.h"
#include "settings.h"
#include "ward_io.h"
#if ACCT_PASSWORD
#include "password.h"
#endif

#include <inttypes.h>
#include <stdio.h>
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
     "[-u UID] [-g GROUP | -U] [-G GROUPS] [-c TEXT] [-b BASE] [-d HOME] [-s SHELL] [-M] [-e DAY] "
     "[-f DAYS] [-r] [-m [-k /etc/skel]] USER | -D (show optional defaults only)"},
    {"usermod", "[-u UID] [-g GROUP] [-l NEW] [-a|-r] [-G GROUPS] [-c TEXT] [-d HOME] [-s SHELL] "
                "[-e DAY] [-f DAYS] "
                "USER | (-L|-U) USER"},
    {"userdel", "USER"},
    {"chage", "[-l [-i] | [-d DAY] [-m MIN] [-M MAX] [-W WARN] [-I INACTIVE] [-E EXPIRE]] USER"},
#if ACCT_PASSWORD
    {"chpasswd", "-e (encoded synthetic workspace batch from standard input)"},
#else
    {"chpasswd", "(credential updates unavailable)"},
#endif
    {"faillock", "--user NAME [--reset]"},
#if !ACCT_CORE
#if ACCT_GSHADOW
    {"gpasswd", "(-a USER | -d USER | -M USERS | -A ADMINS | -r | -R) GROUP"},
#else
    {"gpasswd", "(-a USER | -d USER | -M USERS) GROUP"},
#endif
    {"pwck", "-r | -s"},
    {"grpck", "-r | -s"},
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
    fprintf(stderr, "%s\n", reason);
    return code;
}

static int read_days(ac_span value, int64_t *out)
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
        if (read_days(fields[i], &days[i]))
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
    for (size_t i = 0; i < sizeof(id->bytes); ++i)
        fprintf(stderr, "%02x", (unsigned)id->bytes[i]);
    fputc('\n', stderr);
    return 1;
}

static int failure(acct_domain *domain, const acct_actor *actor, char *const *args, size_t n)
{
    cli_request op;
    if (cli_parse("faillock", args, n, NULL, &op))
        return 2;
    if (op.mode == CLI_FAIL_QUERY) {
        ac_fail_view v;
        acct_rc rc = ac_api_fail_query(domain, actor, op.target, &v);
        if (rc != ACCT_OK)
            return rc == ACCT_NOT_FOUND ? 6 : 1;
        return printf("count=%" PRIu32 " locked=%u remaining=%" PRIu64
                      " permanent=%u restricted=%u\n",
                      v.count, (unsigned)v.locked, v.remaining, (unsigned)v.permanent,
                      (unsigned)v.restricted) < 0 ||
               fflush(stdout) != 0;
    }
    if (op.mode != CLI_FAIL_CLEAR)
        return 2;
    uint64_t request;
    if (ward_rand_bytes(&request, sizeof(request)) != WARD_OK || !request)
        return 1;
    acct_failure event = {0};
    acct_rc rc = ac_api_fail_reserve(domain, actor, op.target, request, actor->expires, &event);
    if (rc != ACCT_OK)
        return rc == ACCT_NOT_FOUND ? 6 : 1;
    acct_result result = {0};
    if (acct_lookup(domain, actor, &event.id, &result) != ACCT_OK || result.phase != ACCT_RESERVED)
        return cli_uncertain(&event.id);
    if (acct_merge_failure(domain, actor, &event, &result) != ACCT_OK || result.phase != ACCT_NEW)
        return cli_uncertain(&event.id);
    return 0;
}

static int commit(acct_domain *domain, const acct_actor *actor, const cli_request *request,
                  uint64_t expected)
{
    acct_scope scope = {.until = actor->expires, .mask = request->make_home ? AC_API_HOME : 0};
    if (ward_rand_bytes(&scope.request, sizeof(scope.request)) != WARD_OK || !scope.request)
        return 1;
    for (size_t i = 0; i < request->count; ++i)
        scope.mask |= AC_API_BIT(request->changes[i].kind);

    acct_query query = {0};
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
        acct_status(view, &live) == ACCT_OK && live.epoch == expected)
        prepared = acct_prepare(domain, actor, view, &intent, &plan);
    acct_view_drop(&view);
    if (prepared != ACCT_OK) {
        acct_plan_drop(&plan);
        if (acct_cancel_op(domain, actor, &query.id, &result) != ACCT_OK ||
            result.phase != ACCT_OLD)
            return cli_uncertain(&query.id);
        return request->make_home && prepared == ACCT_DENIED ? 12 : 1;
    }
    int unchanged = ac_api_plan_unchanged(plan);
    acct_rc rc = acct_apply(domain, actor, &plan, &result);
    if (rc != ACCT_OK || result.phase != (unchanged ? ACCT_OLD : ACCT_NEW))
        return cli_uncertain(&query.id);
    return 0;
}

static int execute(int fd, acct_domain *domain, const acct_actor *actor, const char *tool,
                   char *const *args, size_t n)
{
    int admin = cli_admin(fd, domain, actor, tool, args, n);
    if (admin >= 0)
        return admin;
    if (!strcmp(tool, "useradd") && n == 1 &&
        (!strcmp(args[0], "-D") || !strcmp(args[0], "--defaults")))
        return cli_defaults(fd, domain, actor, 1);

    acct_query query = {0};
    acct_view *view = NULL;
    acct_summary summary = {0};
    ac_scratch index;
    cli_request request;
    int code = 1;
    if (acct_snapshot(domain, actor, &query, &view) == ACCT_OK &&
        acct_status(view, &summary) == ACCT_OK && ac_api_read_index(view, &index) == ACCT_OK) {
        code = cli_parse(tool, args, n, &index, &request);
        if (!code && request.mode == CLI_CHECK) {
            acct_issues issues;
            code = acct_verify(view, &issues) != ACCT_OK;
        } else if (!code)
            code = check_age(view, &request);
    }
    acct_view_drop(&view);
    if (!code && (request.mode == CLI_UNCHANGED || request.mode == CLI_EDIT)) {
        code = cli_builtin_only(fd);
        /* Still report malformed or duplicate creation settings, including
         * explicit overrides. No account or config edit follows this check. */
        if (code == 2 && !strcmp(tool, "useradd") && cli_defaults(fd, domain, actor, 0))
            return 1;
    }
    if (!code && request.mode == CLI_UNCHANGED) {
        /* A forced existing-group success has no reservation. Reconfirm the
         * original epoch and authorization without any receipt side effect. */
        acct_summary current = {0};
        code = acct_snapshot(domain, actor, &query, &view) != ACCT_OK ||
               acct_status(view, &current) != ACCT_OK || current.epoch != summary.epoch;
        acct_view_drop(&view);
    } else if (!code && request.mode == CLI_EDIT)
        code = commit(domain, actor, &request, summary.epoch);
    return code;
}

static int help_flag(const char *value)
{
    return !strcmp(value, "--help") || !strcmp(value, "-h");
}

static int append_flag(const char *value)
{
    return !strcmp(value, "--append") || !strcmp(value, "-a");
}

/* Targetless groupmod accepts help with exactly one append flag. Never
 * interpret a member value such as "-h" as a help request. */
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
    return argc == 3 && !strcmp(tool, "groupmod") &&
           ((help_flag(argv[1]) && append_flag(argv[2])) ||
            (append_flag(argv[1]) && help_flag(argv[2])));
}

int main(int argc, char **argv)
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
    if (usage(tool, argc, argv)) {
        return printf(
                   "Usage: %s --workspace DIR %s\n"
                   "Private synthetic workspace only. Owner mode 0700, simulated administrator.\n"
                   "Profile %s, gshadow %s. IDs 1000-60000, synthetic system IDs 995-999.\n"
                   "No system force or system range override. For useradd -m, precreate workspace\n"
                   "home and empty etc/skel (0700). Default paths and ordinary users only.\n"
                   "Custom defaults are read-only. Account edits require built-in defaults.\n"
                   "After an uncertain update, query the original ID before any further action.\n",
                   tool, tools[pos].syntax, ACCT_CORE ? "core" : "standard",
                   ACCT_GSHADOW ? "on" : "off") < 0 ||
               fflush(stdout) != 0;
    }
    if (argc < 3 || strcmp(argv[1], "--workspace") || !argv[2][0] ||
        !strcmp(argv[2], "--workspace"))
        return report(2);
    for (int i = 3; i < argc; ++i)
        if (!strcmp(argv[i], "--workspace"))
            return report(2);
    /* Failure accounting, migration and maintenance each use their own
     * provider or policy. They do not read the optional creation defaults. */
    int password = !strcmp(tool, "chpasswd");
#if !ACCT_PASSWORD
    if (password)
        return report(2);
#endif
    if (!password && argc == 3)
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
    int accounting = !strcmp(tool, "faillock");
    if (accounting) {
        actor.role = ACCT_FAIL_ADMIN;
        actor.allowed = 0;
    }
    int fd = ac_api_workspace(argv[2]);
    if (fd < 0)
        return report(1);
    acct_config cfg = {.fd = fd,
                       .gshadow = ACCT_GSHADOW,
                       .context = &actor,
                       .current = cli_current,
                       .retention = 86400,
                       .recipients = 1};
    if (accounting)
        cli_failure_config(&cfg);
    acct_domain *domain = NULL;
    acct_rc rc = acct_open(&cfg, &domain);
    int code = rc != ACCT_OK;
#if ACCT_PASSWORD
    if (!code && password) {
        code = close(fd) ? report(1) : cli_password(domain, &actor, argv + 3, (size_t)argc - 3);
        acct_close(&domain);
        return code;
    }
#endif
    if (!code)
        code = accounting ? failure(domain, &actor, argv + 3, (size_t)argc - 3)
                          : execute(fd, domain, &actor, tool, argv + 3, (size_t)argc - 3);
    close(fd);
    acct_close(&domain);
    return code ? report(code) : 0;
}
