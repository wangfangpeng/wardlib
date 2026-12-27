#include "home_plan.h"
#include "ward_test.h"

#include <string.h>

#define S(s) ((ac_span){(s), sizeof(s) - 1})
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define ARGS(...) (ac_span[]){__VA_ARGS__}, sizeof((ac_span[]){__VA_ARGS__}) / sizeof(ac_span)
#define ADD(...) ARGS(S("useradd"), __VA_ARGS__)

/* Only plan the command. Occupied targets and absent templates require
 * independent evidence at preparation, even when resolution succeeds. */
typedef struct {
    const char *id, *create_home, *mask, *mode, *preset;
    acct_rc expected;
    unsigned bits;
    const char *home, *skel, *argv[AC_CMD_ARGS + 1];
} sample;

#define HOME_CASE(id, create, mask, mode, preset, rc, bits, home, skel, ...)                       \
    {id, create, mask, mode, preset, ACCT_##rc, bits, home, skel, {__VA_ARGS__}},
static const sample cases[] = {
#include "home_vectors.inc"
};
static const sample parents[] = {
#include "home_parent_vectors.inc"
};
_Static_assert(COUNT(parents) == 24, "frozen parent cases");
#undef HOME_CASE
_Static_assert(COUNT(cases) == 30, "frozen useradd command count");

static ac_home_plan plan;

static int check(acct_rc expected, const ac_user_source *src, const ac_span *args, size_t count)
{
    static const char zero[AC_LINE_BYTES];
    memset(&plan, 0x55, sizeof(plan));
    WARD_CHECK(ac_home_resolve(src, args, count, &plan) == expected);
    if (!plan.create)
        WARD_CHECK(!plan.mode && !plan.skel_size && !memcmp(plan.skel, zero, sizeof(plan.skel)));
    if (expected == ACCT_OK) {
        WARD_CHECK(plan.source == src->source && plan.login_source == src->login->source);
    } else {
        WARD_CHECK(!plan.source && !plan.login_source && !plan.create && !plan.system &&
                   !plan.name_size && !plan.home_size &&
                   !memcmp(plan.name, zero, sizeof(plan.name)) &&
                   !memcmp(plan.home, zero, sizeof(plan.home)));
    }
    return 0;
}

static int matches(const char *name, const char *home, const char *skel)
{
    return plan.name_size == strlen(name) && !memcmp(plan.name, name, plan.name_size) &&
           plan.home_size == strlen(home) && !memcmp(plan.home, home, plan.home_size) &&
           plan.skel_size == strlen(skel) && !memcmp(plan.skel, skel, plan.skel_size) &&
           plan.create == (*skel != 0);
}

static int observations(const sample *rows, size_t count, const ac_scratch *index)
{
    for (size_t i = 0; i < count; ++i) {
        const sample *s = &rows[i];
        WARD_CHECK(!i || strcmp(rows[i - 1].id, s->id) < 0);
        char file[160];
        int set = strcmp(s->mode, "-") != 0;
        int n = snprintf(file, sizeof(file),
                         "UID_MIN 1000\nUID_MAX 1010\nGID_MIN 1000\nGID_MAX 1010\n"
                         "CREATE_HOME %s\nUMASK %s\n%s%s%s",
                         s->create_home, s->mask, set ? "HOME_MODE " : "", set ? s->mode : "",
                         set ? "\n" : "");
        WARD_CHECK(n > 0 && (size_t)n < sizeof(file));
        ac_defaults login;
        WARD_CHECK(!ac_defaults_parse((ac_span){file, (size_t)n}, i + 1, &login, NULL));
        char user[160];
        int size = snprintf(user, sizeof(user),
                            "HOME=%s\nSHELL=/bin/sh\nGROUP=1000\n%sCREATE_MAIL_SPOOL=no\n%s",
                            !strcmp(s->preset, "base") ? "/home/projects" : "/home",
                            !strcmp(s->preset, "implicit")     ? ""
                            : !strcmp(s->preset, "configured") ? "SKEL=/etc/absent\n"
                                                               : "SKEL=/etc/skel\n",
                            !strcmp(s->preset, "missing") ? "SKEL=/etc/absent\n" : "");
        WARD_CHECK(size > 0 && (size_t)size < sizeof(user));
        ac_user_source src = {
            .source = i + 51, .login = &login, .index = index, .file = {user, (size_t)size}};
        ac_home_config config = {.login = {file, (size_t)n},
                                 .user = src.file,
                                 .login_source = login.source,
                                 .user_source = src.source,
                                 .index = index};
        ac_span argv[AC_CMD_ARGS];
        size_t argc = 0;
        while (s->argv[argc]) {
            WARD_CHECK(argc < COUNT(argv));
            argv[argc] = (ac_span){s->argv[argc], strlen(s->argv[argc])};
            ++argc;
        }
        WARD_CHECK(!check(s->expected, &src, argv, argc));
        WARD_CHECK(!plan.system && plan.mode == s->bits);
        WARD_CHECK(matches(s->expected == ACCT_OK ? "sample" : "", s->home, s->skel));
        ac_home_issue issue;
        WARD_CHECK(ac_home_preflight(&config, argv, argc, &plan, &issue) == s->expected);
        if (!strcmp(s->id, "h13")) {
            WARD_CHECK(issue.origin == AC_HOME_USER_FILE && issue.reason == AC_DEF_DUPLICATE &&
                       issue.user.key == AC_UD_SKEL && issue.user.previous == 4 &&
                       issue.user.line == 6);
        } else if (s->expected)
            WARD_CHECK(issue.origin == AC_HOME_OPTIONS && !issue.source);
        else
            WARD_CHECK(!issue.origin && plan.mode == s->bits && plan.source == src.source &&
                       plan.login_source == login.source);
        WARD_CHECK(matches(s->expected == ACCT_OK ? "sample" : "", s->home, s->skel));
    }
    return 0;
}

static int precedence(ac_user_source src)
{
    WARD_CHECK(!check(ACCT_OK, &src, ADD(S("-b/a"), S("-d/b"), S("x"))));
    WARD_CHECK(matches("x", "/b", ""));
    WARD_CHECK(!check(ACCT_OK, &src, ADD(S("-c"), S("-m"), S("x"))));
    WARD_CHECK(matches("x", "/home/x", ""));
    ac_defaults login;
    WARD_CHECK(!ac_defaults_parse(S("CREATE_HOME yes\nHOME_MODE 0710"), 37, &login, NULL));
    src.login = &login;
    char file[] = "HOME=/srv\nSKEL=/tpl\n";
    src.file = S(file);
    WARD_CHECK(!check(ACCT_OK, &src, ADD(S("--system"), S("x"))));
    WARD_CHECK(plan.system && matches("x", "/srv/x", ""));
    WARD_CHECK(!check(ACCT_OK, &src, ADD(S("-r"), S("-m"), S("-b/base"), S("-k/alt"), S("x"))));
    WARD_CHECK(plan.system && plan.mode == 0710 && matches("x", "/base/x", "/alt"));
    char name[] = {'a', 'b'};
    ac_span target = {name, sizeof(name)};
    WARD_CHECK(!check(ACCT_OK, &src, ADD(target)));
    memset(file, '!', sizeof(file));
    memset(name, '!', sizeof(name));
    WARD_CHECK(!plan.system && plan.mode == 0710 && matches("ab", "/srv/ab", "/tpl"));
    return 0;
}

static int errors(ac_user_source src)
{
    const ac_span paths[] = {S(""),       S("/"),     S("rel"),  S("/a/"),   S("//a"),
                             S("/a/./x"), S("/a/.."), S("/a:b"), S("/a\nb"), S("/a\0b")};
    const ac_span flags[] = {S("-k"), S("-b"), S("-d")};
    for (size_t i = 0; i < COUNT(flags); ++i)
        for (size_t j = 0; j < COUNT(paths); ++j)
            WARD_CHECK(!check(ACCT_FORMAT, &src, ADD(S("-m"), flags[i], paths[j], S("x"))));
    WARD_CHECK(!check(ACCT_FORMAT, &src, ADD(S("-m"), S("-kbad"), S("-k/ok"), S("x"))));
    WARD_CHECK(!check(ACCT_FORMAT, &src, ADD(S("-b.."), S("-d/b"), S("x"))));
    WARD_CHECK(!check(ACCT_FORMAT, &src, ADD(S("-d/b"), S("-b.."), S("x"))));
    WARD_CHECK(!check(ACCT_FORMAT, &src, ADD(S("-d.."), S("-b/a"), S("x"))));
    WARD_CHECK(!check(ACCT_FORMAT, &src, ADD(S("-b/a"), S("-d/b"), S("-b/c"), S("x"))));
    WARD_CHECK(!check(ACCT_FORMAT, &src, ADD(S("-b/a"), S("-d/b"), S("-d/c"), S("x"))));
    WARD_CHECK(!check(ACCT_FORMAT, &src, ADD(S("-m"), S("x"), S("--skel"))));
    WARD_CHECK(!check(ACCT_FORMAT, &src, ADD(S("-m"), S("../x"))));
    WARD_CHECK(!check(ACCT_UNSUPPORTED, &src, ADD(S("--create-home=yes"), S("x"))));
    WARD_CHECK(!check(ACCT_UNSUPPORTED, &src, ARGS(S("usermod"), S("-d/a"), S("x"))));
    WARD_CHECK(!check(ACCT_UNSUPPORTED, &src, ARGS(S("groupadd"), S("x"))));
    WARD_CHECK(ac_home_resolve(&src, ADD(S("x")), NULL) == ACCT_INVALID);
    WARD_CHECK(!check(ACCT_INVALID, NULL, ADD(S("x"))));
    WARD_CHECK(!check(ACCT_INVALID, &src, NULL, 0));
    src.mail_default = AC_UD_MAIL_UNSET;
    WARD_CHECK(!check(ACCT_UNSUPPORTED, &src, ADD(S("x"))));
    src.mail_default = AC_UD_MAIL_NO;
    ac_defaults login = *src.login;
    src.login = &login;
    login.values[AC_DEF_CREATE_HOME].value = 2;
    WARD_CHECK(!check(ACCT_INVALID, &src, ADD(S("x"))));
    login.values[AC_DEF_CREATE_HOME] = (ac_def_value){.value = 1};
    WARD_CHECK(!check(ACCT_INVALID, &src, ADD(S("x"))));
    login.values[AC_DEF_CREATE_HOME] = (ac_def_value){0};
    login.source = 0;
    WARD_CHECK(!check(ACCT_INVALID, &src, ADD(S("x"))));
    login.source = 9;
    src.source = 0;
    WARD_CHECK(!check(ACCT_INVALID, &src, ADD(S("x"))));
    return 0;
}

static int bounds(ac_user_source src)
{
    char name[AC_ID_NAME_MAX + 1];
    memset(name, 'x', sizeof(name));
    ac_span target = {name, AC_ID_NAME_MAX};
    WARD_CHECK(!check(ACCT_OK, &src, ADD(target)) && plan.name_size == AC_ID_NAME_MAX);
    ++target.size;
    WARD_CHECK(!check(ACCT_LIMIT, &src, ADD(target)));
    static char file[AC_LINE_BYTES + 1];
    memset(file, 'a', sizeof(file));
    memcpy(file, "HOME=/", 6);
    src.file = (ac_span){file, AC_LINE_BYTES};
    WARD_CHECK(!check(ACCT_OK, &src, ADD(S("abcd"))));
    WARD_CHECK(plan.home_size == sizeof(plan.home) &&
               !memcmp(plan.home, file + 5, AC_LINE_BYTES - 5) &&
               !memcmp(plan.home + AC_LINE_BYTES - 5, "/abcd", 5));
    WARD_CHECK(!check(ACCT_LIMIT, &src, ADD(S("abcde"))));
    ac_home_config config = {.user = src.file,
                             .user_source = src.source,
                             .login_source = src.login->source,
                             .mail_default = src.mail_default};
    ac_home_issue issue;
    WARD_CHECK(ac_home_preflight(&config, ADD(S("abcde")), &plan, &issue) == ACCT_LIMIT);
    WARD_CHECK(issue.origin == AC_HOME_PROJECTION && !issue.reason && !issue.source &&
               !plan.source && !plan.home_size && !plan.create);
    WARD_CHECK(!check(ACCT_OK, &src, ADD(S("-d/x"), S("abcde"))) && matches("abcde", "/x", ""));
    ++src.file.size;
    WARD_CHECK(!check(ACCT_LIMIT, &src, ADD(S("x"))));
    return 0;
}

/* c01..c16 isolate repeated keys. Blank lines preserve the original line
 * numbers without requiring the unrelated group index or allocation ranges. */
static int duplicate_settings(void)
{
    ac_defaults login;
    ac_user_source src = {.source = 8, .login = &login, .mail_default = AC_UD_MAIL_NO};
    const ac_span base = S("HOME=/home\n\n\nSKEL=/etc/skel\n\nHOME=/home/branch\n");
    const ac_span alt = S("HOME=/home\n\n\nSKEL=/etc/skel\n\nSKEL=/etc/alt\n");
    const ac_span user_files[] = {
        alt,                                                       /* c01, c05, c06, c13, c16 */
        S("HOME=/home\n\n\nSKEL=/etc/skel\n\nSKEL=/etc/skel\n"),   /* c02: identical */
        S("HOME=/home\n\n\nSKEL=/etc/skel\n\nSKEL=/etc/absent\n"), /* c03 */
        S("HOME=/home\n\n\nSKEL=/etc/skel\n\nSKEL=/etc/absent\nSKEL=/etc/alt\n"), /* c04 */
        base                                                                      /* c07, c08 */
    };
    WARD_CHECK(!ac_defaults_parse(S("CREATE_HOME yes\nUMASK 022\n"), 9, &login, NULL));
    ac_user_defaults defaults;
    for (size_t i = 0; i < COUNT(user_files); ++i) {
        src.file = user_files[i];
        ac_user_issue issue;
        WARD_CHECK(ac_user_defaults_read(&src, &defaults, &issue) == AC_DEF_DUPLICATE);
        int home = i == COUNT(user_files) - 1;
        WARD_CHECK(issue.key == (home ? AC_UD_HOME : AC_UD_SKEL) && issue.line == 6 &&
                   issue.previous == (home ? 1u : 4u) && !issue.argument);
        WARD_CHECK(!defaults.source && !defaults.login_source);
        WARD_CHECK(!check(ACCT_FORMAT, &src, ADD(S("sample"))));
        WARD_CHECK(!check(ACCT_FORMAT, &src, ADD(S("-m"), S("sample"))));
    }
    /* Even if a flag would replace or suppress the conflicting value, the
     * entire source must validate before the projection can be used. */
    src.file = base;
    WARD_CHECK(!check(ACCT_FORMAT, &src, ADD(S("-m"), S("-d"), S("/home/sample"), S("sample"))));
    src.file = alt;
    WARD_CHECK(!check(ACCT_FORMAT, &src, ADD(S("-M"), S("sample"))));
    WARD_CHECK(!check(ACCT_FORMAT, &src, ADD(S("-m"), S("-k"), S("/etc/skel"), S("sample"))));
    WARD_CHECK(!check(ACCT_FORMAT, &src, ADD(S("-m"), S("-k"), S("/etc/absent"), S("sample"))));

    const struct {
        ac_span file;
        ac_def_key key;
        size_t first, second;
    } policies[] = {
        {S("\n\n\n\nCREATE_HOME no\nUMASK 022\nUMASK 077\n"), AC_DEF_UMASK, 6, 7}, /* c09 */
        {S("\n\n\n\nCREATE_HOME no\nUMASK 022\nHOME_MODE 0750\nHOME_MODE 0710\n"), AC_DEF_HOME_MODE,
         7, 8}, /* c10 */
        {S("\n\n\n\nCREATE_HOME yes\nUMASK 022\nCREATE_HOME no\n"), AC_DEF_CREATE_HOME, 5,
         7}, /* c11, c14 */
        {S("\n\n\n\nCREATE_HOME no\nUMASK 022\nCREATE_HOME yes\n"), AC_DEF_CREATE_HOME, 5,
         7}, /* c12, c15 */
        {S("\n\n\n\nCREATE_HOME no\nUMASK 022\nUMASK 077\nCREATE_HOME yes\n"), AC_DEF_UMASK, 6, 7}
        /* c13: first duplicate in login.defs */
    };
    src.file = S("HOME=/home/branch\nSKEL=/etc/alt\n");
    for (size_t i = 0; i < COUNT(policies); ++i) {
        ac_def_issue issue;
        WARD_CHECK(ac_defaults_parse(policies[i].file, 9, &login, &issue) == AC_DEF_DUPLICATE);
        WARD_CHECK(issue.source == 9 && issue.key == policies[i].key && issue.other == issue.key &&
                   issue.line == policies[i].second && issue.other_line == policies[i].first);
        WARD_CHECK(!login.source);
        WARD_CHECK(!check(ACCT_INVALID, &src, ADD(S("sample"))));
        WARD_CHECK(!check(ACCT_INVALID, &src, ADD(S("-m"), S("sample"))));
        WARD_CHECK(!check(ACCT_INVALID, &src, ADD(S("-M"), S("sample"))));
    }

    /* Single occurrences allow the configured values and explicit overrides. */
    WARD_CHECK(!ac_defaults_parse(S("CREATE_HOME yes\nUMASK 077\n"), 9, &login, NULL));
    WARD_CHECK(!ac_user_defaults_read(&src, &defaults, NULL));
    WARD_CHECK(defaults.lines[AC_UD_HOME] == 1 && defaults.lines[AC_UD_SKEL] == 2);
    WARD_CHECK(!check(ACCT_OK, &src, ADD(S("sample"))) && plan.mode == 0700 &&
               matches("sample", "/home/branch/sample", "/etc/alt"));
    WARD_CHECK(!check(ACCT_OK, &src, ADD(S("-M"), S("sample"))) &&
               matches("sample", "/home/branch/sample", ""));
    WARD_CHECK(
        !ac_defaults_parse(S("CREATE_HOME no\nUMASK 077\nHOME_MODE 0710\n"), 10, &login, NULL));
    WARD_CHECK(
        !check(ACCT_OK, &src,
               ADD(S("-m"), S("-d"), S("/home/sample"), S("-k"), S("/etc/skel"), S("sample"))));
    WARD_CHECK(plan.mode == 0710 && matches("sample", "/home/sample", "/etc/skel"));
    return 0;
}

typedef struct {
    const char *id, *login, *user, *args[AC_CMD_ARGS + 1];
} override_case;

#define HOME_OVERRIDE(id, login, user, ...) {id, login, user, {__VA_ARGS__}},
static const override_case overrides[] = {
#include "home_override_vectors.inc"
};
#undef HOME_OVERRIDE
_Static_assert(COUNT(overrides) == 16, "frozen configuration cases");

static ac_span text(const char *str)
{
    return (ac_span){str, strlen(str)};
}

static int precheck(acct_rc expected, ac_home_issue *issue, const ac_home_config *config,
                    const ac_span *args, size_t count)
{
    static const unsigned char zero[sizeof(plan)];
    memset(&plan, 0x55, sizeof(plan));
    if (issue)
        memset(issue, 0x55, sizeof(*issue));
    WARD_CHECK(ac_home_preflight(config, args, count, &plan, issue) == expected);
    if (expected != ACCT_OK)
        WARD_CHECK(!memcmp(&plan, zero, sizeof(plan)));
    else {
        WARD_CHECK(plan.login_source == config->login_source && plan.source == config->user_source);
        WARD_CHECK(!issue || (!issue->origin && !issue->reason && !issue->source &&
                              !issue->user.line && !issue->login.line));
    }
    return 0;
}

static int replay_config(const ac_scratch *index)
{
    const struct {
        const char *id, *key;
        ac_home_origin origin;
        size_t first, repeat;
    } expected[] = {
        {"c01", "SKEL", AC_HOME_USER_FILE, 4, 6},
        {"c02", "SKEL", AC_HOME_USER_FILE, 4, 6},
        {"c03", "SKEL", AC_HOME_USER_FILE, 4, 6},
        {"c04", "SKEL", AC_HOME_USER_FILE, 4, 6},
        {"c05", "SKEL", AC_HOME_USER_FILE, 4, 6},
        {"c06", "SKEL", AC_HOME_USER_FILE, 4, 6},
        {"c07", "HOME", AC_HOME_USER_FILE, 1, 6},
        {"c08", "HOME", AC_HOME_USER_FILE, 1, 6},
        {"c09", "UMASK", AC_HOME_LOGIN_FILE, 6, 7},
        {"c10", "HOME_MODE", AC_HOME_LOGIN_FILE, 7, 8},
        {"c11", "CREATE_HOME", AC_HOME_LOGIN_FILE, 5, 7},
        {"c12", "CREATE_HOME", AC_HOME_LOGIN_FILE, 5, 7},
        {"c13", "UMASK", AC_HOME_LOGIN_FILE, 6, 7},
        {"c14", "CREATE_HOME", AC_HOME_LOGIN_FILE, 5, 7},
        {"c15", "CREATE_HOME", AC_HOME_LOGIN_FILE, 5, 7},
        {"c16", "SKEL", AC_HOME_USER_FILE, 4, 6},
    };
    _Static_assert(COUNT(expected) == COUNT(overrides), "missing expected rejection");
    for (size_t i = 0; i < COUNT(overrides); ++i) {
        const override_case *v = &overrides[i];
        WARD_CHECK(!strcmp(v->id, expected[i].id));
        ac_home_config config = {.login = text(v->login),
                                 .user = text(v->user),
                                 .login_source = 301 + i,
                                 .user_source = 401 + i,
                                 .index = index};
        ac_span args[AC_CMD_ARGS];
        size_t n = 0;
        while (v->args[n]) {
            WARD_CHECK(n < COUNT(args));
            args[n] = text(v->args[n]);
            ++n;
        }
        ac_home_issue issue;
        WARD_CHECK(!precheck(ACCT_FORMAT, &issue, &config, args, n));
        WARD_CHECK(issue.origin == expected[i].origin && issue.reason == AC_DEF_DUPLICATE);
        const char *key = ac_home_duplicate_key(&issue);
        WARD_CHECK(key && !strcmp(key, expected[i].key));
        if (issue.origin == AC_HOME_LOGIN_FILE)
            WARD_CHECK(issue.source == config.login_source && !issue.user.line &&
                       issue.login.line == expected[i].repeat &&
                       issue.login.other_line == expected[i].first);
        else
            WARD_CHECK(issue.source == config.user_source && !issue.login.line &&
                       issue.user.line == expected[i].repeat &&
                       issue.user.previous == expected[i].first);
    }
    return 0;
}

static int corrected(const ac_scratch *index)
{
    /* c13, three conflicts in two sources. Supply new snapshots after each
     * independent correction. No automatic choice is made by the library. */
    ac_home_config config = {.login = S("UID_MIN 1000\nUID_MAX 1010\nGID_MIN 1000\nGID_MAX 1010\n"
                                        "CREATE_HOME no\nUMASK 077\nCREATE_HOME yes\n"),
                             .user = text(overrides[12].user),
                             .login_source = 11,
                             .user_source = 12,
                             .index = index};
    ac_home_issue issue;
    WARD_CHECK(!precheck(ACCT_FORMAT, &issue, &config, ADD(S("sample"))));
    WARD_CHECK(issue.origin == AC_HOME_LOGIN_FILE && issue.login.key == AC_DEF_CREATE_HOME &&
               issue.login.other_line == 5 && issue.login.line == 7);
    config.login = S("UID_MIN 1000\nUID_MAX 1010\nGID_MIN 1000\nGID_MAX 1010\n"
                     "CREATE_HOME yes\nUMASK 077\n");
    config.login_source = 13;
    WARD_CHECK(!precheck(ACCT_FORMAT, &issue, &config, ADD(S("sample"))));
    WARD_CHECK(issue.origin == AC_HOME_USER_FILE && issue.user.key == AC_UD_SKEL &&
               issue.user.previous == 4 && issue.user.line == 6);
    config.user = S("HOME=/home\nSHELL=/bin/sh\nGROUP=1000\nSKEL=/etc/alt\nCREATE_MAIL_SPOOL=no\n");
    config.user_source = 14;
    WARD_CHECK(!precheck(ACCT_OK, &issue, &config, ADD(S("sample"))));
    WARD_CHECK(plan.mode == 0700 && matches("sample", "/home/sample", "/etc/alt"));
    WARD_CHECK(!precheck(ACCT_OK, NULL, &config, ADD(S("-M"), S("sample"))));
    WARD_CHECK(matches("sample", "/home/sample", ""));
    return 0;
}

static int reporting(const ac_scratch *index)
{
    ac_home_config config = {.login = S("# one\r\nUMASK 022\r\n\r\nUMASK 022"),
                             .user = S("\nHOME=/a\n# comment\nHOME=/b\nHOME=/c"),
                             .login_source = 9,
                             .user_source = 8,
                             .index = index,
                             .mail_default = AC_UD_MAIL_NO};
    ac_home_issue issue;
    WARD_CHECK(!ac_home_duplicate_key(NULL));
    WARD_CHECK(ac_home_preflight(&config, ADD(S("x")), NULL, &issue) == ACCT_INVALID);
    WARD_CHECK(!issue.origin && !ac_home_duplicate_key(&issue));
    WARD_CHECK(!precheck(ACCT_INVALID, &issue, NULL, ADD(S("x"))) && !issue.origin);
    WARD_CHECK(!precheck(ACCT_FORMAT, &issue, &config, ADD(S("-M"), S("-m"), S("x"))));
    WARD_CHECK(issue.origin == AC_HOME_OPTIONS && !issue.source && !issue.reason);
    WARD_CHECK(!precheck(ACCT_FORMAT, &issue, &config, ADD(S("-M"), S("x"))));
    WARD_CHECK(issue.login.other_line == 2 && issue.login.line == 4 &&
               issue.login.key == AC_DEF_UMASK && ac_home_duplicate_key(&issue));
    ac_home_issue bad = issue;
    ++bad.source;
    WARD_CHECK(!ac_home_duplicate_key(&bad));
    bad = issue;
    bad.login.other_line = bad.login.line;
    WARD_CHECK(!ac_home_duplicate_key(&bad));
    bad = issue;
    bad.login.other = AC_DEF_HOME_MODE;
    WARD_CHECK(!ac_home_duplicate_key(&bad));
    bad = issue;
    bad.login.other_line = 0;
    WARD_CHECK(!ac_home_duplicate_key(&bad));
    bad.origin = AC_HOME_OPTIONS;
    WARD_CHECK(!ac_home_duplicate_key(&bad));
    config.login = S("UID_MIN 2000\nUID_MIN 2000");
    WARD_CHECK(!precheck(ACCT_FORMAT, &issue, &config, ADD(S("x"))));
    WARD_CHECK(issue.reason == AC_DEF_DUPLICATE && !ac_home_duplicate_key(&issue));
    config.login = S("UMASK 022");
    WARD_CHECK(!precheck(ACCT_FORMAT, &issue, &config, ADD(S("x"))));
    WARD_CHECK(issue.user.previous == 2 && issue.user.line == 4 && ac_home_duplicate_key(&issue));
    issue.user.previous = issue.user.line;
    WARD_CHECK(!ac_home_duplicate_key(&issue));
    config.user = S("GROUPS=base,base");
    WARD_CHECK(!precheck(ACCT_FORMAT, &issue, &config, ADD(S("x"))));
    WARD_CHECK(issue.reason == AC_DEF_DUPLICATE && issue.user.key == AC_UD_GROUPS &&
               !issue.user.previous && !ac_home_duplicate_key(&issue));
    config.user = S("SHELL=/bin/sh\nSHELL=/bin/sh");
    WARD_CHECK(!precheck(ACCT_FORMAT, &issue, &config, ADD(S("x"))));
    WARD_CHECK(issue.reason == AC_DEF_DUPLICATE && !ac_home_duplicate_key(&issue));
    config.user = S("HOME=/ok\nSKEL=bad");
    WARD_CHECK(!precheck(ACCT_FORMAT, &issue, &config, ADD(S("x"))));
    WARD_CHECK(issue.reason == AC_DEF_FORMAT && !ac_home_duplicate_key(&issue));
    config.user = S("GROUP=1000");
    config.index = NULL;
    WARD_CHECK(!precheck(ACCT_UNSUPPORTED, &issue, &config, ADD(S("x"))));
    WARD_CHECK(issue.reason == AC_DEF_MISSING && issue.user.key == AC_UD_GROUP);
    config.user = S("");
    config.login_source = 0;
    WARD_CHECK(!precheck(ACCT_INVALID, &issue, &config, ADD(S("x"))));
    WARD_CHECK(issue.origin == AC_HOME_LOGIN_FILE && issue.reason == AC_DEF_ARGUMENT);
    return 0;
}

static int preflight_tests(void)
{
    const ac_span files[AC_TABLES] = {
        S("root:x:0:0::/root:/bin/sh"), S("root:!:::::::"), S("root:x:0:\nbase:x:1000:"), {0}};
    ac_scratch index;
    WARD_CHECK(!ac_index_files(files, 0, 0, &index).error);
    WARD_CHECK(!observations(cases, COUNT(cases), &index));
    WARD_CHECK(!observations(parents, COUNT(parents), &index));
    WARD_CHECK(!replay_config(&index) && !corrected(&index) && !reporting(&index));
    memset(&index, 0, sizeof(index));
    return 0;
}

int main(void)
{
    ac_defaults login;
    WARD_CHECK(!ac_defaults_parse(S(""), 9, &login, NULL));
    ac_user_source src = {.source = 8, .login = &login, .mail_default = AC_UD_MAIL_NO};
    WARD_CHECK(!precedence(src));
    WARD_CHECK(!errors(src));
    WARD_CHECK(!bounds(src));
    WARD_CHECK(!duplicate_settings());
    WARD_CHECK(!preflight_tests());
    return 0;
}
