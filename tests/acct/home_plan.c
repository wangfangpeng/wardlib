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

static int observations(void)
{
    for (size_t i = 0; i < COUNT(cases); ++i) {
        const sample *s = &cases[i];
        WARD_CHECK(!i || strcmp(cases[i - 1].id, s->id) < 0);
        char file[96];
        int set = strcmp(s->mode, "-") != 0;
        int n = snprintf(file, sizeof(file), "CREATE_HOME %s\nUMASK %s\n%s%s\n", s->create_home,
                         s->mask, set ? "HOME_MODE " : "", set ? s->mode : "");
        WARD_CHECK(n > 0 && (size_t)n < sizeof(file));
        ac_defaults login;
        WARD_CHECK(!ac_defaults_parse((ac_span){file, (size_t)n}, i + 1, &login, NULL));
        ac_user_source src = {.source = i + 51, .login = &login, .mail_default = AC_UD_MAIL_NO};
        if (!strcmp(s->preset, "missing"))
            src.file = S("SKEL=/etc/skel\nSKEL=/etc/absent\n");
        else if (!strcmp(s->preset, "configured"))
            src.file = S("SKEL=/etc/absent\n");
        else if (strcmp(s->preset, "implicit"))
            src.file = S("SKEL=/etc/skel\n");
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
    }
    return 0;
}

static int precedence(ac_user_source src)
{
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
    WARD_CHECK(!check(ACCT_FORMAT, &src, ADD(S("-b/a"), S("-d/b"), S("x"))));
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

int main(void)
{
    ac_defaults login;
    WARD_CHECK(!ac_defaults_parse(S(""), 9, &login, NULL));
    ac_user_source src = {.source = 8, .login = &login, .mail_default = AC_UD_MAIL_NO};
    WARD_CHECK(!observations());
    WARD_CHECK(!precedence(src));
    WARD_CHECK(!errors(src));
    WARD_CHECK(!bounds(src));
    WARD_CHECK(!duplicate_settings());
    return 0;
}
