#include "admin.h"
#include "output.h"
#include "api_disk.h"
#include "api_state.h"
#include "settings.h"
#include "ward_io.h"
#include <stdio.h>
#include <string.h>

#if !ACCT_CORE
/* The verifier can identify a missing counterpart by a line in the other
 * table. Name that table's actual source, never any field from the row. */
static int failed(ac_issue issue, int candidate, int users)
{
    static const char *const names[] = {"passwd", "shadow", "group", "gshadow"};
    static const char *const errors[] = {[AC_ARGUMENT] = "Invalid input",
                                         [AC_LIMIT] = "Limit exceeded",
                                         [AC_EMPTY] = "Empty input",
                                         [AC_SEPARATOR] = "Invalid separator",
                                         [AC_COLUMNS] = "Wrong field count",
                                         [AC_NAME] = "Invalid name",
                                         [AC_NUMBER] = "Invalid number",
                                         [AC_LIST] = "Invalid list or layout",
                                         [AC_DUPLICATE] = "Duplicate entry",
                                         [AC_ROOT] = "Invalid root record",
                                         [AC_REFERENCE] = "Unresolved reference",
                                         [AC_DISABLED] = "Table disabled",
                                         [AC_MEMBER_MISMATCH] = "Membership mismatch"};
    if ((unsigned)issue.table >= AC_TABLES || !issue.error ||
        (unsigned)issue.error >= sizeof(errors) / sizeof(*errors) || !errors[issue.error]) {
        fputs(candidate ? "Candidate check unavailable.\n" : "Workspace check unavailable.\n",
              stderr);
        return CLI_CHECK_UNAVAILABLE;
    }
    int paired = (issue.table == AC_PASSWD || issue.table == AC_SHADOW) == users;
    const char *heading = !candidate ? "Workspace table"
                          : paired   ? "Candidate table"
                                     : "Candidate reference to workspace table";
    cli_message(stderr, "%s %s, line ", heading, names[issue.table]);
    if (issue.line)
        cli_message(stderr, "%zu", issue.line);
    else
        fputs("unknown", stderr);
    fputs(", field ", stderr);
    if (issue.field)
        cli_message(stderr, "%zu", issue.field);
    else
        fputs("unknown", stderr);
    cli_message(stderr, ". %s.\n", errors[issue.error]);
    return CLI_CHECK_INVALID;
}

static int check(acct_domain *d, const acct_actor *a, int users, int candidate, int quiet)
{
    acct_view *v = NULL;
    ac_issue issue = {0};
    acct_rc rc = acct_snapshot(d, a, &(acct_query){0}, &v);
    if (rc == ACCT_RECOVERY && !candidate) {
        issue = ad_primary_issue(d, a, users);
    } else if (!rc && candidate) {
        rc = ad_candidate(v, users, &issue);
    } else if (!rc) {
        acct_issues first = {0};
        rc = cli_validate_login(v, quiet) ? ACCT_INVALID : acct_verify(v, &first);
        if (first.count)
            issue = (ac_issue){(ac_error)first.code, (ac_kind)first.table, first.line, first.field};
        if ((rc == ACCT_OK || issue.error) && ac_api_view_epoch(v) != ACCT_OK) {
            issue = (ac_issue){0};
            rc = ACCT_CONFLICT;
        }
    }
    acct_view_drop(&v);
    if (rc || issue.error)
        return failed(issue, candidate, users);
    return 0;
}

/* Only -s enters the existing write path. Implicit checks never read stdin,
 * issue an operation ID, repair a file or fall back to a different pair. */
static int inspect(acct_domain *d, const acct_actor *a, int users, char *const *args, size_t n)
{
    if (n == 1 && (!strcmp(args[0], "-s") || !strcmp(args[0], "--sort")))
        return -1;
    /* Sorting cannot be combined with a read-only check. Handle the
     * conflict without opening either file or starting an edit. */
    if (n == 2) {
        int sort = 0, read_only = 0;
        for (size_t i = 0; i < n; ++i) {
            sort |= !strcmp(args[i], "-s") || !strcmp(args[i], "--sort");
            read_only |= !strcmp(args[i], "-r") || !strcmp(args[i], "--read-only");
        }
        if (sort && read_only) {
            cli_message(stderr, "%s: -s and -r are incompatible\n", users ? "pwck" : "grpck");
            return CLI_CHECK_UNAVAILABLE;
        }
    }
    size_t pos = 0;
    int readonly = 0, quiet = 0;
    while (pos < n && args[pos][0] == '-') {
        const char *flag = args[pos++];
        if (!strcmp(flag, "-r") || !strcmp(flag, "--read-only"))
            ++readonly;
        else if (!strcmp(flag, users ? "-q" : "-S") ||
                 !strcmp(flag, users ? "--quiet" : "--silence-warnings"))
            ++quiet;
        else if (!strcmp(flag, users ? "-rq" : "-rS") || !strcmp(flag, users ? "-qr" : "-Sr")) {
            ++readonly;
            ++quiet;
        } else if (readonly && !strcmp(flag, "--") && pos == n)
            break;
        else
            return 2;
        if (readonly > 1 || quiet > 1)
            return 2;
    }
    if (pos == n)
        return check(d, a, users, 0, quiet);
    /* File operands name a single, predefined pair. No argv filename is opened. */
    if (!readonly || n - pos != ((users || ACCT_GSHADOW) ? 2u : 1u) ||
        strcmp(args[pos], users ? "candidate/passwd" : "candidate/group") ||
        (n - pos == 2 && strcmp(args[pos + 1], users ? "candidate/shadow" : "candidate/gshadow")))
        return 2;
    return check(d, a, users, 1, quiet);
}
#endif

int cli_admin(acct_domain *d, const acct_actor *a, const char *tool, char *const *args, size_t n)
{
#if !ACCT_CORE
    if (!strcmp(tool, "pwck") || !strcmp(tool, "grpck")) {
        int rc = inspect(d, a, !strcmp(tool, "pwck"), args, n);
        if (rc >= 0)
            return rc;
    }
#endif
    ac_api_action action = AC_API_ADMIN_END;
    ac_span name = {0};
    if (n == 1 && (!strcmp(args[0], "-s") || !strcmp(args[0], "--sort"))) {
        if (!strcmp(tool, "pwck"))
            action = AC_API_SORT_USERS;
        if (!strcmp(tool, "grpck"))
            action = AC_API_SORT_GROUPS;
    } else if (n == 2 && (!strcmp(tool, "usermod") || !strcmp(tool, "gpasswd"))) {
        if (!strcmp(tool, "usermod")) {
            if (!strcmp(args[0], "-L") || !strcmp(args[0], "--lock"))
                action = AC_API_USER_LOCK;
            if (!strcmp(args[0], "-U") || !strcmp(args[0], "--unlock"))
                action = AC_API_USER_UNLOCK;
        } else if (ACCT_GSHADOW) {
            if (!strcmp(args[0], "-r") || !strcmp(args[0], "--remove-password"))
                action = AC_API_GROUP_CLEAR;
            if (!strcmp(args[0], "-R") || !strcmp(args[0], "--restrict"))
                action = AC_API_GROUP_RESTRICT;
        }
        if (action != AC_API_ADMIN_END) {
            name = (ac_span){args[1], strlen(args[1])};
            if (!name.size || name.size > AC_ID_NAME_MAX || name.data[0] == '-' ||
                !ac_name_valid(name))
                return 2;
        }
    }
    if (action == AC_API_ADMIN_END)
        return -1;
    acct_scope scope = {.mask = AC_API_BIT(action), .until = a->expires};
    acct_query q = {0};
    if (ward_rand_bytes(&scope.request, sizeof(scope.request)) != WARD_OK || !scope.request ||
        acct_issue_op(d, a, &scope, &q.id) != ACCT_OK)
        return 1;
    acct_result result;
    if (acct_lookup(d, a, &q.id, &result) != ACCT_OK || result.phase != ACCT_RESERVED)
        return cli_uncertain(&q.id);
    acct_view *v = NULL;
    acct_plan *p = NULL;
    acct_rc rc = acct_snapshot(d, a, &q, &v);
    cli_config config;
    if (!rc && cli_settings(v, NULL, &config))
        rc = ACCT_INVALID;
    if (!rc)
        rc = ac_api_admin_plan(v, action, name, &p);
    acct_view_drop(&v);
    if (rc) {
        acct_plan_drop(&p);
        if (acct_cancel_op(d, a, &q.id, &result) != ACCT_OK || result.phase != ACCT_OLD)
            return cli_uncertain(&q.id);
        return rc == ACCT_NOT_FOUND ? 6 : 1;
    }
    int unchanged = ac_api_plan_unchanged(p);
    rc = acct_apply(d, a, &p, &result);
    if (rc != ACCT_OK || result.phase != (unchanged ? ACCT_OLD : ACCT_NEW))
        return cli_uncertain(&q.id);
    return 0;
}
