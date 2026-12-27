#include "option_policy.h"

#include <string.h>

typedef struct {
    const char *id, *short_name, *long_name;
    int takes_value;
    ac_option_reason reason;
} rule;

/* Command-specific, exact aliases. A required value is deliberately
 * opaque: the disabled subsystem is never invoked to validate its syntax. */
static const rule rules[] = {{"useradd.01", "", "--badname", 0, AC_OPTION_BADNAME},
                             {"usermod.02", "-b", "--badname", 0, AC_OPTION_BADNAME},
                             {"pwck.01", "", "--badname", 0, AC_OPTION_BADNAME},
                             {"useradd.18", "-o", "--non-unique", 0, AC_OPTION_NON_UNIQUE},
                             {"usermod.12", "-o", "--non-unique", 0, AC_OPTION_NON_UNIQUE},
                             {"groupadd.05", "-o", "--non-unique", 0, AC_OPTION_NON_UNIQUE},
                             {"groupmod.05", "-o", "--non-unique", 0, AC_OPTION_NON_UNIQUE},
                             {"groupdel.01", "-f", "--force", 0, AC_OPTION_FORCE_DELETE},
                             {"userdel.01", "-f", "--force", 0, AC_OPTION_FORCE_DELETE},
                             {"chpasswd.04", "-m", "--md5", 0, AC_OPTION_MD5},
                             {"useradd.08", "-F", "--add-subids-for-system", 0, AC_OPTION_SUBIDS},
                             {"usermod.20", "-v", "--add-subuids", 1, AC_OPTION_SUBIDS},
                             {"usermod.21", "-V", "--del-subuids", 1, AC_OPTION_SUBIDS},
                             {"usermod.22", "-w", "--add-subgids", 1, AC_OPTION_SUBIDS},
                             {"usermod.23", "-W", "--del-subgids", 1, AC_OPTION_SUBIDS},
                             {"useradd.26", "-Z", "--selinux-user", 1, AC_OPTION_SELINUX},
                             {"useradd.27", "", "--selinux-range", 1, AC_OPTION_SELINUX},
                             {"userdel.06", "-Z", "--selinux-user", 0, AC_OPTION_SELINUX},
                             {"usermod.24", "-Z", "--selinux-user", 1, AC_OPTION_SELINUX},
                             {"usermod.25", "", "--selinux-range", 1, AC_OPTION_SELINUX}};
_Static_assert(sizeof(rules) / sizeof(*rules) == 20, "frozen HOST policy options");

static int equal(ac_span span, const char *text)
{
    return span.size == strlen(text) && !memcmp(span.data, text, span.size);
}

static int in_scope(ac_span tool, const rule *r)
{
    /* The last three bytes are always a dot and two decimal digits. */
    return tool.size == strlen(r->id) - 3 && !memcmp(tool.data, r->id, tool.size);
}

static const rule *match(ac_span tool, ac_span flag)
{
    for (size_t i = 0; i < sizeof(rules) / sizeof(*rules); i++) {
        const rule *r = &rules[i];
        if (in_scope(tool, r) && (equal(flag, r->short_name) || equal(flag, r->long_name)))
            return r;
    }
    return NULL;
}

/* Supplements to the ordinary grammar, only for the eight tools in
 * this table. Knowing arity is not permission to use any of these flags. */
static int other_arity(ac_span tool, ac_span flag)
{
    int arity = ac_cmd_option_arity(tool, flag);
    if (arity >= 0)
        return arity;
    if (equal(flag, "-R") || equal(flag, "--root"))
        return 1;
    if ((equal(flag, "-P") || equal(flag, "--prefix")) && !equal(tool, "pwck"))
        return 1;
    int add = equal(tool, "useradd"), modify = equal(tool, "usermod");
    if ((add || modify || equal(tool, "groupadd") || equal(tool, "groupmod")) &&
        (equal(flag, "-p") || equal(flag, "--password")))
        return 1;
    if (add && (equal(flag, "-k") || equal(flag, "--skel")))
        return 1;
    if (add && (equal(flag, "-m") || equal(flag, "--create-home") || equal(flag, "-D") ||
                equal(flag, "--defaults")))
        return 0;
    if (modify && (equal(flag, "-m") || equal(flag, "--move-home") || equal(flag, "-L") ||
                   equal(flag, "--lock") || equal(flag, "-U") || equal(flag, "--unlock")))
        return 0;
    if (equal(tool, "userdel") && (equal(flag, "-r") || equal(flag, "--remove")))
        return 0;
    if (equal(tool, "chpasswd") && (equal(flag, "-e") || equal(flag, "--encrypted")))
        return 0;
    return -1;
}

static acct_rc validate(const ac_span *argv, size_t argc)
{
    if (!argv || !argc)
        return ACCT_INVALID;
    if (argc > AC_CMD_ARGS)
        return ACCT_LIMIT;
    size_t left = AC_LINE_BYTES;
    for (size_t i = 0; i < argc; i++) {
        if (!argv[i].data)
            return ACCT_INVALID;
        if (argv[i].size > left)
            return ACCT_LIMIT;
        if (memchr(argv[i].data, 0, argv[i].size))
            return ACCT_FORMAT;
        left -= argv[i].size;
    }
    for (size_t i = 0; i < sizeof(rules) / sizeof(*rules); i++)
        if (in_scope(argv[0], &rules[i]))
            return ACCT_OK;
    return ACCT_NOT_FOUND;
}

static void found(ac_option_result *first, const rule *r, size_t index)
{
    if (first->id) {
        first->malformed = 1;
        return;
    }
    int disabled = r->reason == AC_OPTION_SUBIDS || r->reason == AC_OPTION_SELINUX;
    *first = (ac_option_result){.id = r->id,
                                .index = index,
                                .reason = r->reason,
                                .kind = disabled ? AC_OPTION_DISABLED : AC_OPTION_REFUSED,
                                .exit_code = 2};
}

acct_rc ac_option_policy(const ac_span *argv, size_t argc, ac_option_result *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_option_result){0};
    acct_rc rc = validate(argv, argc);
    if (rc)
        return rc;
    ac_option_result first = {0};
    ac_span tool = argv[0];
    for (size_t i = 1; i < argc; i++) {
        ac_span token = argv[i];
        if (token.size < 2 || token.data[0] != '-')
            continue;
        if (equal(token, "--"))
            break;
        if (equal(token, "-h") || equal(token, "--help"))
            return ACCT_NOT_FOUND;
        /* -aU is a single observed groupmod spelling. There is no
         * generic clustering of switches in the HOST grammar. */
        int long_form = token.data[1] == '-';
        size_t end = 2;
        if (long_form)
            while (end < token.size && token.data[end] != '=')
                end++;
        if (equal(tool, "groupmod") && equal(token, "-aU"))
            end = token.size;
        ac_span flag = {token.data, end};
        const rule *r = match(tool, flag);
        int needs = r ? r->takes_value : other_arity(tool, flag);
        if (needs < 0)
            return ACCT_UNSUPPORTED;
        if (r)
            found(&first, r, i);
        if (!needs) {
            if (end < token.size)
                return ACCT_FORMAT;
            continue;
        }
        /* A value consumes the entire remainder or the entire next token,
         * including an apparent flag or end marker. */
        if (end < token.size) {
            if (r && long_form && end + 1 == token.size)
                first.malformed = 1;
        } else if (i + 1 == argc) {
            if (!r)
                return ACCT_FORMAT;
            first.malformed = 1;
        } else {
            ++i;
            if (r && !argv[i].size)
                first.malformed = 1;
        }
    }
    if (!first.id)
        return ACCT_NOT_FOUND;
    *out = first;
    if (first.malformed)
        return ACCT_FORMAT;
    return first.kind == AC_OPTION_DISABLED ? ACCT_UNSUPPORTED : ACCT_DENIED;
}
