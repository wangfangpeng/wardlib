#include "admin.h"
#include "settings.h"
#include "ward_io.h"
#include <stdio.h>
#include <string.h>

int cli_admin(int fd, acct_domain *d, const acct_actor *a, const char *tool, char *const *args,
              size_t n)
{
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
    int check = cli_builtin_only(fd);
    if (check)
        return check;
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
