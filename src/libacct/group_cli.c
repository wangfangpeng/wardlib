#include "group_cli.h"
#include "domain_internal.h"
#include "option_policy.h"

#include <string.h>

#define S(text) ((ac_span){text, sizeof(text) - 1})

static int equal(ac_span x, const char *s)
{
    return x.size == strlen(s) && !memcmp(x.data, s, x.size);
}

static void diagnostic(ac_group_cli_result *out, int code, ac_group_reason reason)
{
    static const char *const text[] = {
        [AC_GROUP_CLI_USAGE] = "Invalid group command arguments.\n",
        [AC_GROUP_CLI_NUMERIC_NAME] = "A new group name cannot consist only of digits.\n",
        [AC_GROUP_CLI_GID] = "The requested group ID is unavailable.\n",
        [AC_GROUP_CLI_MISSING_GROUP] = "The selected group does not exist.\n",
        [AC_GROUP_CLI_PRIMARY] = "The group is still a primary group.\n",
        [AC_GROUP_CLI_NAME_TAKEN] = "The proposed group name is already in use.\n",
        [AC_GROUP_CLI_MISSING_MEMBER] = "A requested group member does not exist.\n",
        [AC_GROUP_CLI_POLICY] = "The requested group option is disabled by HOST policy.\n"};
    out->has_exit = 1;
    out->exit_code = code;
    out->reason = reason;
    out->error = (ac_span){text[reason], strlen(text[reason])};
}

static void describe(ac_group_cli_result *out, acct_rc rc)
{
    const ac_dispatch_result *r = &out->edit;
    if (!rc) {
        if (r->kind == AC_CMD_HELP && r->help.size)
            out->output = r->help;
        else if (r->kind != AC_CMD_EDIT || !r->id.request || r->id.scope != ACCT_GROUPS ||
                 (r->receipt.outcome != AC_TX_NEW &&
                  !(r->unchanged && r->receipt.outcome == AC_TX_OLD)))
            return;
        out->has_exit = 1;
        out->exit_code = 0;
        return;
    }
    if (rc == ACCT_UNKNOWN || rc == ACCT_IO || rc == ACCT_RECOVERY)
        return;
    int code = ac_dispatch_group_exit(r);
    switch (code) {
    case 2:
        diagnostic(out, code, AC_GROUP_CLI_USAGE);
        break;
    case 4:
        diagnostic(out, code, AC_GROUP_CLI_GID);
        break;
    case 6:
        diagnostic(out, code, AC_GROUP_CLI_MISSING_GROUP);
        break;
    case 8:
        diagnostic(out, code, AC_GROUP_CLI_PRIMARY);
        break;
    case 9:
        diagnostic(out, code, AC_GROUP_CLI_NAME_TAKEN);
        break;
    case 10:
        diagnostic(out, code, AC_GROUP_CLI_MISSING_MEMBER);
        break;
    default:
        break;
    }
}

/* A policy miss still requires normal parsing. If the policy scanner
 * rejected the surrounding grammar, only a proven parser rejection
 * may be forwarded for a more specific usage diagnostic. */
static int parser_rejects(const ac_span *argv, size_t argc)
{
    ac_cmd_request r;
    ac_cmd_binding b;
    ac_cmd_list list;
    ac_group_error error;
    return ac_cmd_parse_dispatch(argv, argc, &r, &b, &list, &error) != ACCT_OK;
}

acct_rc ac_group_cli_run(const ac_dispatch_profile *profile, const ac_span *argv, size_t argc,
                         uint64_t request, uint64_t until, ac_group_cli_result *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_group_cli_result){.exit_code = -1};
    acct_rc rc = ac_cmd_validate_argv(argv, argc);
    if (rc)
        return rc;
    int modify = equal(argv[0], "groupmod");
    if (!modify && !equal(argv[0], "groupadd") && !equal(argv[0], "groupdel"))
        return ACCT_UNSUPPORTED;
    if (modify && ac_cmd_group_target(argv[argc - 1])) {
        if ((argc == 3 && equal(argv[1], "--help")) ||
            (argc == 4 && equal(argv[1], "-a") && equal(argv[2], "-h"))) {
            const ac_span help[] = {S("groupmod"), S("--help")};
            rc = ac_dispatch_run(NULL, help, 2, 0, 0, &out->edit);
            describe(out, rc);
            return rc;
        }
        if (argc == 4 &&
            ((equal(argv[1], "-aU") && equal(argv[2], "-h")) ||
             (equal(argv[1], "-U") && (equal(argv[2], "-h") || equal(argv[2], "--help"))))) {
            rc = ac_dispatch_group_member_probe(profile, argv[3], argv[2], equal(argv[1], "-aU"),
                                                request, until, &out->edit);
            describe(out, rc);
            return rc;
        }
    }
    ac_option_result rule;
    rc = ac_option_policy(argv, argc, &rule);
    if (rule.id) {
        diagnostic(out, rule.exit_code, AC_GROUP_CLI_POLICY);
        return rule.malformed ? ACCT_FORMAT : ACCT_UNSUPPORTED;
    }
    if (rc != ACCT_NOT_FOUND && !parser_rejects(argv, argc))
        return rc;
    /* Actor lookup may invalidate the caller's argv, including on errors. */
    int numeric = ac_cmd_numeric_group_name(argv, argc);
    rc = ac_dispatch_run(profile, argv, argc, request, until, &out->edit);
    describe(out, rc);
    if (rc == ACCT_FORMAT && !out->has_exit && !out->edit.id.request && numeric)
        diagnostic(out, 3, AC_GROUP_CLI_NUMERIC_NAME);
    return rc;
}
