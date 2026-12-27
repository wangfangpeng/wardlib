#include "usage.h"
#include "ward_test.h"

#include <string.h>

#define S(x) ((ac_span){(x), sizeof(x) - 1})
#define COUNT(a) (sizeof(a) / sizeof(*(a)))

static int help_pages(void)
{
    static const struct {
        ac_span tool;
        const char *example;
    } cases[] = {{S("useradd"), "-D, --defaults"},
                 {S("usermod"), "-r, --remove"},
                 {S("userdel"), "userdel NAME"},
                 {S("groupadd"), "-U, --users"},
                 {S("groupmod"), "-n, --new-name"},
                 {S("groupdel"), "groupdel GROUP"},
                 {S("chage"), "-i, --iso8601"},
                 {S("chpasswd"), "-s, --sha-rounds"},
                 {S("gpasswd"), "-a, --add"},
                 {S("pwck"), "-q, --quiet"},
                 {S("grpck"), "-S, --silence-warnings"},
                 {S("faillock"), "--user NAME [--reset]"}};
    for (size_t i = 0; i < COUNT(cases); ++i) {
        const char short_flag[2] = {'-', 'h'};
        ac_span argv[] = {cases[i].tool, {short_flag, 2}, S("extra")};
        ac_span a, b;
        WARD_CHECK(!ac_usage(argv, 2, &a));
        WARD_CHECK(a.data && a.size == strlen(a.data) && a.size && a.data[a.size - 1] == '\n');
        WARD_CHECK(!strncmp(a.data, "HOST usage\n", 11) && strstr(a.data, argv[0].data));
        WARD_CHECK(strstr(a.data, cases[i].example) && strstr(a.data, "-h, --help"));
        WARD_CHECK(!strstr(a.data, "--prefix") && !strstr(a.data, "--password") &&
                   !strstr(a.data, "--encrypted") && !strstr(a.data, "--dir "));
        if (!strcmp(argv[0].data, "useradd")) {
            const char *first = strstr(a.data, "-b, --base-dir");
            const char *defaults = strstr(a.data, "Separate defaults adapter");
            WARD_CHECK(first && defaults && first < defaults && strstr(defaults, "-b, --base-dir"));
            WARD_CHECK(strstr(first, "unless -d specifies the full home path"));
            WARD_CHECK(strstr(a.data, "trusted creation profile") &&
                       strstr(a.data, "-M, --no-create-home") &&
                       strstr(a.data, "-U, --user-group") &&
                       strstr(a.data, "-N, --no-user-group") && strstr(a.data, "-r, --system"));
        }
        if (!strcmp(argv[0].data, "groupdel"))
            WARD_CHECK(strstr(a.data, "Forced deletion is unsupported") &&
                       !strstr(a.data, "--force"));
        if (!strcmp(argv[0].data, "groupadd") || !strcmp(argv[0].data, "groupmod"))
            WARD_CHECK(strstr(a.data, "Use -U once") && strstr(a.data, "commas alone"));
        if (!strcmp(argv[0].data, "groupadd"))
            WARD_CHECK(strstr(a.data, "trusted creation profile") &&
                       strstr(a.data, "With -f, -U sets members only for a new group") &&
                       strstr(a.data, "separate system permission") &&
                       strstr(a.data, "-r, --system"));
        if (!strcmp(argv[0].data, "groupmod"))
            WARD_CHECK(strstr(a.data, "-a, --append ") && strstr(a.data, "nonempty -U") &&
                       strstr(a.data, "exact group name") && strstr(a.data, "leading zeroes") &&
                       strstr(a.data, "-U '' without -a clears"));
        int pwck = !strcmp(argv[0].data, "pwck");
        if (pwck || !strcmp(argv[0].data, "grpck")) {
            WARD_CHECK(strstr(a.data, pwck ? "  pwck -s\n" : "  grpck -s\n"));
            WARD_CHECK(strstr(a.data, "-s, --sort ") && strstr(a.data, "Use alone."));
            WARD_CHECK(strstr(a.data, pwck ? "passwd and shadow by UID"
                                           : "groups by GID with gshadow if enabled"));
        } else {
            WARD_CHECK(!strstr(a.data, "--sort"));
        }
        argv[1] = S("--help");
        WARD_CHECK(!ac_usage(argv, 2, &b) && b.size == a.size && b.data == a.data);
        WARD_CHECK(ac_usage(argv, 3, &a) == ACCT_FORMAT && !a.data && !a.size);
        argv[1] = S("--");
        argv[2] = S("-h");
        WARD_CHECK(ac_usage(argv, 3, &b) == ACCT_NOT_FOUND && !b.data && !b.size);
    }
    return 0;
}

static int append_help(void)
{
    const ac_span base[] = {S("groupmod"), S("-h")};
    const ac_span append[] = {S("-a"), S("--append")}, help[] = {S("-h"), S("--help")};
    ac_span expected, out;
    WARD_CHECK(!ac_usage(base, 2, &expected));
    for (size_t i = 0; i < COUNT(append); ++i)
        for (size_t k = 0; k < COUNT(help); ++k)
            for (int first = 0; first <= 1; ++first) {
                ac_span argv[] = {base[0], first ? append[i] : help[k],
                                  first ? help[k] : append[i]};
                WARD_CHECK(!ac_usage(argv, 3, &out) && expected.size == out.size &&
                           !memcmp(expected.data, out.data, out.size));
            }
    return 0;
}

static int invalid(void)
{
    static const char large[AC_LINE_BYTES] = {'x'};
    const struct {
        ac_span args[4];
        size_t argc;
        acct_rc result;
    } cases[] = {
        {{S("usermod"), S("-c"), S("-h")}, 3, ACCT_NOT_FOUND},
        {{S("useradd"), S("--comment"), S("--help")}, 3, ACCT_NOT_FOUND},
        {{S("useradd"), S("--comment=a"), S("--help")}, 3, ACCT_FORMAT},
        {{S("chpasswd"), S("-s"), S("--help")}, 3, ACCT_NOT_FOUND},
        {{S("groupmod"), S("-aU"), S("--help")}, 3, ACCT_NOT_FOUND},
        {{S("groupmod"), S("-aU"), S("-h")}, 3, ACCT_NOT_FOUND},
        {{S("groupmod"), S("--users"), S("-h"), S("aux")}, 4, ACCT_NOT_FOUND},
        {{S("groupmod"), S("-ah")}, 2, ACCT_NOT_FOUND},
        {{S("groupmod"), S("-ha")}, 2, ACCT_NOT_FOUND},
        {{S("groupmod"), S("aux"), S("-h")}, 3, ACCT_FORMAT},
        {{S("groupmod"), S("-aU"), S("-h"), S("aux")}, 4, ACCT_NOT_FOUND},
        {{S("groupmod"), S("-U"), S("-h"), S("aux")}, 4, ACCT_NOT_FOUND},
        {{S("groupmod"), S("-U"), S("--help"), S("aux")}, 4, ACCT_NOT_FOUND},
        {{S("groupmod"), S("-a"), S("-h"), S("aux")}, 4, ACCT_FORMAT},
        {{S("groupmod"), S("--help"), S("aux")}, 3, ACCT_FORMAT},
        {{S("groupmod"), S("--help"), S("-h")}, 3, ACCT_FORMAT},
        {{S("usermod"), S("-a"), S("-h")}, 3, ACCT_FORMAT},
        {{S("groupmod"), S("-aU"), S("bob"), S("-h")}, 4, ACCT_FORMAT},
        {{S("groupadd"), S("-aU"), S("--help")}, 3, ACCT_FORMAT},
        {{S("chpasswd"), S("--crypt-method"), S("-h")}, 3, ACCT_NOT_FOUND},
        {{S("chpasswd"), S("--sha-rounds"), S("-h")}, 3, ACCT_NOT_FOUND},
        {{S("chpasswd"), S("-c"), S("-h")}, 3, ACCT_NOT_FOUND},
        {{S("chpasswd"), S("-cSM3"), S("-h")}, 3, ACCT_FORMAT},
        {{S("pwck")}, 0, ACCT_INVALID},
        {{S("pwck")}, 1, ACCT_NOT_FOUND},
        {{S("pwck"), S("-r")}, 2, ACCT_NOT_FOUND},
        {{S("pwck"), S("-s")}, 2, ACCT_NOT_FOUND},
        {{S("grpck"), S("--sort")}, 2, ACCT_NOT_FOUND},
        {{S("pwck"), S("-s"), S("-h")}, 3, ACCT_FORMAT},
        {{S("grpck"), S("--help"), S("--sort")}, 3, ACCT_FORMAT},
        {{S("pwck"), S("--help=value")}, 2, ACCT_NOT_FOUND},
        {{S("pwck"), S("-hq")}, 2, ACCT_NOT_FOUND},
        {{S("pwck"), S("-h"), S("--help")}, 3, ACCT_FORMAT},
        {{S("pwck"), S("-r"), S("--help")}, 3, ACCT_FORMAT},
        {{S("pwck"), S("-h"), S("")}, 3, ACCT_FORMAT},
        {{S("pwck"), S("-h\0")}, 2, ACCT_FORMAT},
        {{S("pw\0ck"), S("-h")}, 2, ACCT_FORMAT},
        {{S("pwck"), {NULL, 0}}, 2, ACCT_INVALID},
        {{S("pwck"), S("-h"), {NULL, 2}}, 3, ACCT_INVALID},
        {{S("pwck"), {large, sizeof(large)}}, 2, ACCT_LIMIT},
        {{S("pwck")}, AC_CMD_ARGS + 1, ACCT_LIMIT},
        {{S(""), S("-h")}, 2, ACCT_UNSUPPORTED},
        {{S("unknown"), S("--help")}, 2, ACCT_UNSUPPORTED},
        {{S("/bin/pwck"), S("--help")}, 2, ACCT_UNSUPPORTED},
    };
    ac_span out = S("stale");
    WARD_CHECK(ac_usage(NULL, 2, &out) == ACCT_INVALID && !out.data && !out.size);
    WARD_CHECK(ac_usage(cases[0].args, 1, NULL) == ACCT_INVALID);
    for (size_t i = 0; i < COUNT(cases); ++i) {
        out = S("stale");
        WARD_CHECK(ac_usage(cases[i].args, cases[i].argc, &out) == cases[i].result);
        WARD_CHECK(!out.size && !out.data);
    }
    return 0;
}

static int diagnostics(ac_cmd_tool tool)
{
    ac_usage_message m;
    const char *name = tool == AC_TOOL_PWCK ? "pwck" : "grpck";
    const ac_issue none = {0}, problem = {AC_NUMBER, AC_SHADOW, 3, 4};
    const ac_error errors[] = {AC_ARGUMENT,       AC_LIMIT, AC_EMPTY,     AC_SEPARATOR,
                               AC_COLUMNS,        AC_NAME,  AC_NUMBER,    AC_LIST,
                               AC_DUPLICATE,      AC_ROOT,  AC_REFERENCE, AC_DISABLED,
                               AC_MEMBER_MISMATCH};
    const acct_rc statuses[] = {ACCT_INVALID, ACCT_LIMIT,       ACCT_FORMAT,   ACCT_NOT_FOUND,
                                ACCT_DENIED,  ACCT_UNSUPPORTED, ACCT_CONFLICT, ACCT_BUSY,
                                ACCT_IO,      ACCT_RECOVERY,    ACCT_UNKNOWN};
    WARD_CHECK(!ac_usage_format(tool, 0, ACCT_OK, none, AC_USAGE_WARNING, &m));
    WARD_CHECK(m.kind == AC_MESSAGE_WARNING && m.size == strlen(m.text) &&
               strstr(m.text, " warning  Record needs review.\n") &&
               !strncmp(m.text, name, strlen(name)));
    WARD_CHECK(!ac_usage_format(tool, 1, ACCT_OK, none, AC_USAGE_WARNING, &m));
    WARD_CHECK(m.kind == AC_MESSAGE_EMPTY && !m.size && !m.text[0]);
    for (int quiet = 0; quiet <= 1; ++quiet) {
        WARD_CHECK(!ac_usage_format(tool, quiet, ACCT_OK, none, AC_USAGE_NONE, &m));
        WARD_CHECK(m.kind == AC_MESSAGE_EMPTY && !m.size && !m.text[0]);
        for (size_t i = 0; i < COUNT(errors); ++i) {
            ac_issue issue = {errors[i], AC_GSHADOW, SIZE_MAX, SIZE_MAX};
            acct_rc expected = issue.error == AC_LIMIT ? ACCT_LIMIT : ACCT_FORMAT;
            WARD_CHECK(ac_usage_format(tool, quiet, ACCT_OK, issue, AC_USAGE_WARNING, &m) ==
                       expected);
            WARD_CHECK(m.kind == AC_MESSAGE_ERROR && m.size == strlen(m.text) &&
                       strstr(m.text, " error  gshadow line ") && strstr(m.text, " field "));
            if (issue.error == AC_MEMBER_MISMATCH)
                WARD_CHECK(strstr(m.text, "Group and gshadow member sets differ."));
            WARD_CHECK(ac_usage_format(tool, quiet, expected, issue, AC_USAGE_TRUNCATED, &m) ==
                       expected);
            WARD_CHECK(m.size == strlen(m.text) && strstr(m.text, " Diagnostic list truncated.\n"));
        }
        for (size_t i = 0; i < COUNT(statuses); ++i) {
            acct_rc status = statuses[i];
            WARD_CHECK(ac_usage_format(tool, quiet, status, none, AC_USAGE_WARNING, &m) == status);
            WARD_CHECK(m.kind == AC_MESSAGE_ERROR && m.size == strlen(m.text) &&
                       strstr(m.text, " error  ") && !strstr(m.text, "warning"));
            WARD_CHECK(ac_usage_format(tool, quiet, status, problem, AC_USAGE_TRUNCATED, &m) ==
                       status);
            if (status == ACCT_LIMIT || status == ACCT_FORMAT) {
                WARD_CHECK(strstr(
                    m.text, "shadow line 3 field 4  Invalid number. Diagnostic list truncated.\n"));
            } else {
                WARD_CHECK(!strstr(m.text, "shadow") && !strstr(m.text, "line ") &&
                           !strstr(m.text, "truncated"));
                if (status == ACCT_DENIED || status == ACCT_NOT_FOUND)
                    WARD_CHECK(strstr(m.text, " error  Access denied.\n"));
            }
        }
        WARD_CHECK(ac_usage_format(tool, quiet, ACCT_OK, none, AC_USAGE_TRUNCATED, &m) ==
                   ACCT_LIMIT);
        WARD_CHECK(m.kind == AC_MESSAGE_ERROR && strstr(m.text, "Diagnostic list truncated.\n"));
    }
    ac_issue unknown = {AC_EMPTY, AC_TABLES, 1, 2};
    WARD_CHECK(ac_usage_format(tool, 1, ACCT_FORMAT, unknown, AC_USAGE_NONE, &m) == ACCT_FORMAT);
    WARD_CHECK(m.kind == AC_MESSAGE_ERROR && strstr(m.text, " error  Invalid record.\n"));
    WARD_CHECK(ac_usage_format(tool, 2, ACCT_OK, none, AC_USAGE_WARNING, &m) == ACCT_INVALID);
    WARD_CHECK(m.kind == AC_MESSAGE_EMPTY && !m.size && !m.text[0]);
    WARD_CHECK(ac_usage_format(tool, 0, ACCT_OK, none, AC_USAGE_NOTE_END, &m) == ACCT_INVALID);
    WARD_CHECK(ac_usage_format(tool, 0, ACCT_OK, none, AC_USAGE_NONE, NULL) == ACCT_INVALID);
    WARD_CHECK(ac_usage_format(AC_TOOL_USERADD, 0, ACCT_OK, none, AC_USAGE_NONE, &m) ==
               ACCT_INVALID);
    return 0;
}

int main(void)
{
    WARD_CHECK(!help_pages());
    WARD_CHECK(!append_help());
    WARD_CHECK(!invalid());
    WARD_CHECK(!diagnostics(AC_TOOL_PWCK));
    WARD_CHECK(!diagnostics(AC_TOOL_GRPCK));
    return 0;
}
