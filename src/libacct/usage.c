#include "usage.h"

#include <stdio.h>
#include <string.h>

/* Keep these pages self-contained. They describe the restricted HOST model
 * and have no dependency on the process, current user, locale or filesystem. */
#define HELP "  -h, --help                Show this help alone.\n"
static const struct {
    const char *name, *text;
} pages[] = {
    {"useradd",
     "HOST usage\n"
     "  useradd -u UID -g GID [OPTIONS] NAME\n"
     "  useradd [OPTIONS] NAME\n"
     "  A trusted creation profile is required to omit -u or -g. It can\n"
     "  allocate a UID, pick a default group and supply three age limits.\n"
     "  -u, --uid UID             Set the numeric user ID.\n"
     "  -g, --gid GROUP           Use a numeric GID or a name with that profile.\n"
     "  -c, --comment TEXT        Set the account comment.\n"
     "  -d, --home-dir PATH       Set an absolute path without creating a directory.\n"
     "  -s, --shell PATH          Set an absolute shell path.\n"
     "  -G, --groups LIST         Set supplementary groups by name.\n"
     "  -e, --expiredate DATE     Set the account expiration date.\n"
     "  -f, --inactive DAYS       Set the inactive period.\n"
     "Options requiring a trusted creation profile\n"
     "  -b, --base-dir PATH       Use PATH/NAME unless -d specifies the full home path.\n"
     "  -K, --key PAIR            Narrow UID_MIN or UID_MAX with KEY=VALUE. No -r.\n"
     "  -l, --no-log-init         Skip optional login record initialization.\n"
     "  Both require separate permission. Use -K once per key.\n"
     "  -M, --no-create-home      Never create a home directory.\n"
     "  -N, --no-user-group       Suppress the matching primary group. Conflicts with -U.\n"
     "  -U, --user-group          Create a matching group. Conflicts with -g and -N.\n"
     "  -r, --system              Use system IDs and omit default ages. No -e or -f.\n"
     "  USERGROUPS_ENAB may select a matching group when -g and -N are absent.\n"
     "Separate defaults adapter\n"
     "  useradd -D [DEFAULTS]\n"
     "  -D, --defaults            Read defaults or prepare a candidate change.\n"
     "  -b, --base-dir PATH       Set the default home base.\n"
     "  -e, --expiredate DATE     Use YYYY-MM-DD or an empty value.\n"
     "  -f, --inactive DAYS       Use a nonnegative count or -1.\n"
     "  -g, --gid GROUP           Select an existing group by name or number.\n"
     "  -s, --shell PATH          Use an absolute path or an empty value.\n" HELP},
    {"usermod",
     "HOST usage\n"
     "  usermod OPTIONS NAME\n"
     "  -u, --uid UID             Change the numeric user ID.\n"
     "  -g, --gid GROUP           Use a numeric GID. A trusted profile also accepts names.\n"
     "  -l, --login NAME          Rename the account.\n"
     "  -c, --comment TEXT        Replace the account comment.\n"
     "  -d, --home PATH           Set an absolute path without moving files.\n"
     "  -s, --shell PATH          Set an absolute shell path.\n"
     "  -G, --groups LIST         Replace supplementary groups by name.\n"
     "  -a, --append              Add the groups given with -G.\n"
     "  -r, --remove              Remove the groups given with -G.\n"
     "  -e, --expiredate DATE     Set the account expiration date.\n"
     "  -f, --inactive DAYS       Set the inactive period.\n" HELP},
    {"userdel", "HOST usage\n"
                "  userdel NAME\n"
                "  Remove the synthetic account. Home files stay untouched.\n" HELP},
    {"groupadd",
     "HOST usage\n"
     "  groupadd [-r] [-K PAIR] [-g GID] [-U USERS] GROUP\n"
     "  groupadd -f [-K PAIR] [-g GID] [-U USERS] GROUP\n"
     "  groupadd -r -f [-g GID] [-U USERS] GROUP\n"
     "  -f, --force               Accept an existing in-range group unchanged or\n"
     "                            reselect an occupied GID. Separate permission required.\n"
     "  Use -U once. Duplicate names and empty fields are skipped.\n"
     "  A list of commas alone is invalid.\n"
     "  With -f, -U sets members only for a new group.\n"
     "  Combining -r and -f requires separate system permission and a trusted range.\n"
     "  Omitting -g or using -f, -K or -r requires a trusted creation profile.\n"
     "  -K, --key PAIR            Narrow GID_MIN or GID_MAX with KEY=VALUE. No -r.\n"
     "  Requires separate profile permission. Use -K once per key.\n"
     "  -r, --system              Use the system group ID range.\n"
     "  -g, --gid GID             Set the numeric group ID.\n"
     "  -U, --users USERS         List members separated by commas.\n" HELP},
    {"groupmod", "HOST usage\n"
                 "  groupmod OPTIONS GROUP\n"
                 "  Use the exact group name, including leading zeroes. No GID lookup.\n"
                 "  A targetless help request also accepts one append flag.\n"
                 "  Use -U once. Duplicate names and empty fields are skipped.\n"
                 "  A list of commas alone is invalid. -U '' without -a clears members.\n"
                 "  -a, --append              Append instead of replacing with nonempty -U.\n"
                 "  -g, --gid GID             Change the numeric group ID.\n"
                 "  -n, --new-name GROUP      Rename the group.\n"
                 "  -U, --users USERS         Replace the member list.\n" HELP},
    {"groupdel", "HOST usage\n"
                 "  groupdel GROUP\n"
                 "  Forced deletion is unsupported.\n"
                 "  Remove a synthetic group that is no longer a primary group.\n" HELP},
    {"chage", "HOST usage\n"
              "  chage -l [-i] NAME\n"
              "  chage OPTIONS NAME\n"
              "  -l, --list                Read the account age settings.\n"
              "  -i, --iso8601             Request ISO dates with -l.\n"
              "  -d, --lastday DATE        Set the last change date.\n"
              "  -E, --expiredate DATE     Set the account expiration date.\n"
              "  -I, --inactive DAYS       Set the inactive period.\n"
              "  -m, --mindays DAYS        Set the minimum age.\n"
              "  -M, --maxdays DAYS        Set the maximum age.\n"
              "  -W, --warndays DAYS       Set the warning period.\n"
              "  Use YYYY-MM-DD from 1970 onward or a nonnegative UTC day number.\n" HELP},
    {"chpasswd",
     "HOST usage\n"
     "  chpasswd [-c METHOD] [-s ROUNDS]\n"
     "  The non-PAM adapter takes a separate synthetic batch of up to 16 rows.\n"
     "  -c, --crypt-method METHOD Request the configured SM3, SHA256 or SHA512 method.\n"
     "  -s, --sha-rounds ROUNDS   Request the configured SHA256 or SHA512 round count.\n" HELP},
    {"gpasswd", "HOST usage\n"
                "  gpasswd -a USER GROUP\n"
                "  gpasswd -d USER GROUP\n"
                "  gpasswd [-A USERS] [-M USERS] GROUP\n"
                "  -a, --add USER            Add one member.\n"
                "  -d, --delete USER         Remove one member.\n"
                "  -A, --administrators USERS Replace administrators with gshadow enabled.\n"
                "  -M, --members USERS       Replace members.\n"
                "  Supply at least one option. Use comma-separated lists for -A and -M.\n" HELP},
    {"pwck", "HOST usage\n"
             "  pwck -r [-q]\n"
             "  pwck -s\n"
             "  -r, --read-only           Check the synthetic account snapshot.\n"
             "  -q, --quiet               Hide warnings. Errors remain visible.\n"
             "  -s, --sort                Sort passwd and shadow by UID. Use alone.\n" HELP},
    {"grpck",
     "HOST usage\n"
     "  grpck -r [-S]\n"
     "  grpck -s\n"
     "  -r, --read-only           Check the synthetic group snapshot.\n"
     "  -S, --silence-warnings    Hide warnings. Errors remain visible.\n"
     "  -s, --sort                Sort groups by GID with gshadow if enabled. Use alone.\n" HELP},
    {"faillock",
     "HOST usage\n"
     "  faillock --user NAME [--reset]\n"
     "  --user NAME               Inspect one authorized failure record.\n"
     "  --reset                   Clear only that record with separate authorization.\n" HELP}};
#undef HELP

static int equal(ac_span word, const char *expected)
{
    size_t n = strlen(expected);
    return word.size == n && !memcmp(word.data, expected, n);
}

acct_rc ac_usage(const ac_span *argv, size_t argc, ac_span *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_span){0};
    if (!argv || !argc)
        return ACCT_INVALID;
    if (argc > AC_CMD_ARGS)
        return ACCT_LIMIT;
    size_t left = AC_LINE_BYTES;
    size_t help_at = 0;
    for (size_t i = 0; i < argc; ++i) {
        ac_span arg = argv[i];
        if (!arg.data)
            return ACCT_INVALID;
        if (arg.size > left)
            return ACCT_LIMIT;
        if (memchr(arg.data, 0, arg.size))
            return ACCT_FORMAT;
        left -= arg.size;
    }
    for (size_t i = 1; i < argc; ++i) {
        ac_span arg = argv[i];
        if (equal(arg, "--"))
            break;
        if (equal(arg, "-h") || equal(arg, "--help")) {
            help_at = i;
            break;
        }
        if (ac_cmd_takes_next(argv[0], arg))
            ++i;
    }
    if (!help_at)
        return ACCT_NOT_FOUND;
    /* Targetless groupmod accepts an append flag with help in either
     * order. A value consumed by -U never reaches this branch. */
    if (argc != 2) {
        if (argc != 3 || !equal(argv[0], "groupmod"))
            return ACCT_FORMAT;
        ac_span other = argv[help_at == 1 ? 2 : 1];
        if (!equal(other, "-a") && !equal(other, "--append"))
            return ACCT_FORMAT;
    }
    for (size_t i = 0; i < sizeof(pages) / sizeof(*pages); ++i) {
        if (equal(argv[0], pages[i].name)) {
            *out = (ac_span){pages[i].text, strlen(pages[i].text)};
            return ACCT_OK;
        }
    }
    return ACCT_UNSUPPORTED;
}

static const char *reason(ac_error issue)
{
    switch (issue) {
    case AC_LIMIT:
        return "Record limit exceeded.";
    case AC_EMPTY:
        return "Empty record or table.";
    case AC_SEPARATOR:
        return "Invalid record separator.";
    case AC_COLUMNS:
        return "Unexpected field count.";
    case AC_NAME:
        return "Invalid name.";
    case AC_NUMBER:
        return "Invalid number.";
    case AC_LIST:
        return "Invalid member list.";
    case AC_DUPLICATE:
        return "Duplicate entry.";
    case AC_ROOT:
        return "Invalid root account.";
    case AC_REFERENCE:
        return "Inconsistent reference.";
    case AC_MEMBER_MISMATCH:
        return "Group and gshadow member sets differ.";
    case AC_DISABLED:
        return "Disabled table contains records.";
    default:
        return "Invalid record.";
    }
}

static const char *failure(acct_rc status)
{
    switch (status) {
    case ACCT_INVALID:
        return "Invalid request.";
    case ACCT_LIMIT:
        return "Check limit exceeded.";
    case ACCT_FORMAT:
        return "Invalid record.";
    case ACCT_UNSUPPORTED:
        return "Unsupported check.";
    case ACCT_CONFLICT:
        return "Snapshot changed.";
    case ACCT_BUSY:
        return "Account store is busy.";
    case ACCT_IO:
        return "Could not read the account store.";
    case ACCT_RECOVERY:
        return "Account recovery required.";
    case ACCT_UNKNOWN:
        return "Check outcome unknown.";
    default:
        return "Access denied.";
    }
}

acct_rc ac_usage_format(ac_cmd_tool tool, int quiet, acct_rc result, ac_issue issue,
                        ac_usage_note note, ac_usage_message *out)
{
    if (!out)
        return ACCT_INVALID;
    *out = (ac_usage_message){0};
    if ((tool != AC_TOOL_PWCK && tool != AC_TOOL_GRPCK) || (quiet != 0 && quiet != 1) ||
        note < AC_USAGE_NONE || note >= AC_USAGE_NOTE_END)
        return ACCT_INVALID;
    const char *name = tool == AC_TOOL_PWCK ? "pwck" : "grpck";
    if (result == ACCT_OK && issue.error == AC_OK && note != AC_USAGE_TRUNCATED) {
        if (quiet || note == AC_USAGE_NONE)
            return ACCT_OK;
        out->kind = AC_MESSAGE_WARNING;
    } else {
        out->kind = AC_MESSAGE_ERROR;
        if (result == ACCT_OK)
            result =
                note == AC_USAGE_TRUNCATED || issue.error == AC_LIMIT ? ACCT_LIMIT : ACCT_FORMAT;
    }
    static const char *const tables[AC_TABLES] = {"passwd", "shadow", "group", "gshadow"};
    int detailed = result == ACCT_FORMAT || result == ACCT_LIMIT;
    const char *suffix =
        detailed && note == AC_USAGE_TRUNCATED ? " Diagnostic list truncated." : "";
    int n;
    if (issue.error != AC_OK && (unsigned)issue.table < AC_TABLES && detailed) {
        n = snprintf(out->text, sizeof(out->text), "%s error  %s line %zu field %zu  %s%s\n", name,
                     tables[issue.table], issue.line, issue.field, reason(issue.error), suffix);
    } else {
        const char *text =
            out->kind == AC_MESSAGE_WARNING ? "Record needs review." : failure(result);
        n = snprintf(out->text, sizeof(out->text), "%s %s  %s%s\n", name,
                     out->kind == AC_MESSAGE_WARNING ? "warning" : "error", text, suffix);
    }
    if (n < 0 || (size_t)n >= sizeof(out->text)) {
        *out = (ac_usage_message){0};
        return ACCT_LIMIT;
    }
    out->size = (size_t)n;
    return result;
}
