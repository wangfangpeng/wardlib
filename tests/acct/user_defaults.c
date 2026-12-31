#include "user_defaults.h"
#include "ward_test.h"

#include <string.h>

#define S(s) ((ac_span){(s), sizeof(s) - 1})
#define ARGS(...) (ac_span[]){__VA_ARGS__}, sizeof((ac_span[]){__VA_ARGS__}) / sizeof(ac_span)
#define CMD(...) ARGS(S("useradd"), S("-D"), __VA_ARGS__)
#define SHOW ARGS(S("useradd"), S("-D"))
#define MATCH(s, lit) ((s).size == sizeof(lit) - 1 && !memcmp((s).data, (lit), (s).size))

static int reading(ac_user_source src)
{
    ac_user_defaults d;
    ac_user_issue issue;
    WARD_CHECK(!ac_user_defaults_read(&src, &d, &issue));
    WARD_CHECK(!issue.line && d.source == 8 && d.login_source == 9 && !d.warnings);
    WARD_CHECK(d.group == 1000 && !d.group_count && d.inactive == -1 && d.log_init &&
               !d.create_mail);
    WARD_CHECK(MATCH(d.values[AC_UD_HOME], "/home") && MATCH(d.values[AC_UD_SKEL], "/etc/skel"));
    WARD_CHECK(MATCH(d.values[AC_UD_USRSKEL], "/usr/etc/skel"));
    WARD_CHECK(!d.values[AC_UD_EXPIRE].size && !d.values[AC_UD_SHELL].size);
    WARD_CHECK(d.mask == 022 && d.home_mode == 0755 && !d.mask_line && !d.mode_line);
    for (size_t k = 0; k < AC_UD_KEYS; ++k)
        WARD_CHECK(!d.lines[k]);
    src.mail_default = AC_UD_MAIL_YES;
    WARD_CHECK(!ac_user_defaults_read(&src, &d, NULL) && d.create_mail);
    src.mail_default = AC_UD_MAIL_UNSET;
    WARD_CHECK(ac_user_defaults_read(&src, &d, &issue) == AC_DEF_MISSING && !d.source &&
               issue.key == AC_UD_CREATE_MAIL && !issue.line);
    ac_defaults login;
    WARD_CHECK(!ac_defaults_parse(S("UMASK 027"), 13, &login, NULL));
    src.login = &login;
    src.file = S(" # note\r\n\nENV.2=not shown\nUMASK=0000\nGROUP = staff\nGROUPS=0,users\n"
                 "HOME=/var/homes\nINACTIVE=9223372036854775807\nEXPIRE=2000-02-29\nSHELL=/bin/sh\n"
                 "SKEL=/templates\nCREATE_MAIL_SPOOL=yes\nLOG_INIT=no\nUSRSKEL=/extra");
    WARD_CHECK(!ac_user_defaults_read(&src, &d, &issue));
    WARD_CHECK(d.group == 10 && d.group_count == 2 && d.groups[0] == 0 && d.groups[1] == 1000);
    WARD_CHECK(d.warnings == 2 && d.first_unknown == 3 && d.create_mail && !d.log_init &&
               d.inactive == INT64_MAX && MATCH(d.values[AC_UD_EXPIRE], "2000-02-29"));
    WARD_CHECK(d.mask == 027 && d.home_mode == 0750 && d.mask_line == 1 && !d.mode_line);
    for (size_t k = 0; k < AC_UD_KEYS; ++k)
        WARD_CHECK(d.lines[k] == k + 5);
    WARD_CHECK(MATCH(d.values[AC_UD_USRSKEL], "/extra"));
    WARD_CHECK(!ac_defaults_parse(S("UMASK 0000\nHOME_MODE 0700"), 14, &login, NULL));
    WARD_CHECK(!ac_user_defaults_read(&src, &d, NULL) && !d.mask && d.home_mode == 0700 &&
               d.mode_line == 2 && d.login_source == 14);
    login.values[AC_DEF_UMASK].value = 01000;
    WARD_CHECK(ac_user_defaults_read(&src, &d, NULL) == AC_DEF_RANGE);
    login.values[AC_DEF_UMASK].value = 0;
    login.values[AC_DEF_HOME_MODE].value = 01000;
    WARD_CHECK(ac_user_defaults_read(&src, &d, NULL) == AC_DEF_RANGE);
    login.source = 0;
    WARD_CHECK(ac_user_defaults_read(&src, &d, NULL) == AC_DEF_ARGUMENT);
    src.login = NULL;
    WARD_CHECK(ac_user_defaults_read(&src, &d, NULL) == AC_DEF_ARGUMENT);
    return 0;
}

static int errors(ac_user_source src)
{
    ac_user_defaults d;
    ac_user_issue issue;
    WARD_CHECK(ac_user_defaults_read(&src, NULL, NULL) == AC_DEF_ARGUMENT);
    WARD_CHECK(ac_user_defaults_read(NULL, &d, NULL) == AC_DEF_ARGUMENT);
    src.source = 0;
    WARD_CHECK(ac_user_defaults_read(&src, &d, NULL) == AC_DEF_ARGUMENT);
    src.source = 8;
    src.mail_default = AC_UD_MAIL_YES;
    ++src.mail_default;
    WARD_CHECK(ac_user_defaults_read(&src, &d, NULL) == AC_DEF_ARGUMENT);
    src.mail_default = AC_UD_MAIL_YES;
    src.file = (ac_span){NULL, 1};
    WARD_CHECK(ac_user_defaults_read(&src, &d, NULL) == AC_DEF_ARGUMENT);
    src.file = (ac_span){"x", SIZE_MAX};
    WARD_CHECK(ac_user_defaults_read(&src, &d, NULL) == AC_DEF_LIMIT);
#define BAD(lit, error, row)                                                                       \
    do {                                                                                           \
        src.file = S(lit);                                                                         \
        d.source = 123;                                                                            \
        WARD_CHECK(ac_user_defaults_read(&src, &d, &issue) == (error));                            \
        WARD_CHECK(issue.line == (row) && !d.source && !d.values[AC_UD_HOME].data);                \
    } while (0)
    BAD(" HOME=/first\n# other\nHOME=/second", AC_DEF_DUPLICATE, 3);
    WARD_CHECK(issue.previous == 1 && issue.key == AC_UD_HOME);
    BAD("HOME /home", AC_DEF_FORMAT, 1);
    BAD("HOME", AC_DEF_FORMAT, 1);
    src.file = S("   \nfoo-bar=42\n_1=foo\nA-b.c=1");
    WARD_CHECK(!ac_user_defaults_read(&src, &d, NULL) && d.warnings == 3 && d.first_unknown == 2);
    BAD("key:malformed=0", AC_DEF_FORMAT, 1);
    BAD("=value", AC_DEF_FORMAT, 1);
    BAD("UNKNOWN=\0abc", AC_DEF_FORMAT, 1);
    BAD("# note\177", AC_DEF_FORMAT, 1);
    BAD("# note\r", AC_DEF_FORMAT, 1);
    BAD("\rHOME=/example", AC_DEF_FORMAT, 1);
    BAD("HOME=/home extra", AC_DEF_FORMAT, 1);
    BAD("HOME=/home#unseparated", AC_DEF_FORMAT, 1);
    BAD("HOME=   ", AC_DEF_FORMAT, 1);
    BAD("LOG_INIT=on", AC_DEF_FORMAT, 1);
    BAD("CREATE_MAIL_SPOOL=", AC_DEF_FORMAT, 1);
    BAD("SKEL=../../skel", AC_DEF_FORMAT, 1);
    BAD("USRSKEL=other", AC_DEF_FORMAT, 1);
    BAD("USRSKEL=/home/../other", AC_DEF_FORMAT, 1);
    BAD("USRSKEL=\nUSRSKEL=/extra", AC_DEF_DUPLICATE, 2);
    WARD_CHECK(issue.key == AC_UD_USRSKEL && issue.previous == 1);
    BAD("INACTIVE=-2", AC_DEF_FORMAT, 1);
    BAD("INACTIVE=05", AC_DEF_FORMAT, 1);
    BAD("INACTIVE=", AC_DEF_FORMAT, 1);
    BAD("INACTIVE=9223372036854775808", AC_DEF_RANGE, 1);
    BAD("GROUP=010", AC_DEF_FORMAT, 1);
    BAD("GROUP~=10", AC_DEF_FORMAT, 1);
    BAD("GROUP=4294967295", AC_DEF_RANGE, 1);
    BAD("GROUP=absent", AC_DEF_MISSING, 1);
    src.file = S("GROUP=root");
    WARD_CHECK(!ac_user_defaults_read(&src, &d, NULL) && d.group == 0);
    BAD("GROUP=123", AC_DEF_CONFLICT, 1);
    BAD("GROUP=12:", AC_DEF_FORMAT, 1);
    BAD("GROUPS=staff,10", AC_DEF_DUPLICATE, 1);
    BAD("GROUPS=users,missing", AC_DEF_MISSING, 1);
    BAD("GROUPS=users,", AC_DEF_FORMAT, 1);
    BAD("GROUPS=staff, users", AC_DEF_FORMAT, 1);
    BAD("EXPIRE=2023-02-29", AC_DEF_FORMAT, 1);
    BAD("EXPIRE=2100-02-29", AC_DEF_FORMAT, 1);
    BAD("EXPIRE=1969-12-31", AC_DEF_FORMAT, 1);
    BAD("EXPIRE=1970-01-00", AC_DEF_FORMAT, 1);
    BAD("EXPIRE=1970-00-01", AC_DEF_FORMAT, 1);
    BAD("EXPIRE=1970-13-01", AC_DEF_FORMAT, 1);
    BAD("EXPIRE=1970-12-32", AC_DEF_FORMAT, 1);
    BAD("EXPIRE=1970-04-31", AC_DEF_FORMAT, 1);
    BAD("EXPIRE=19xx-04-30", AC_DEF_FORMAT, 1);
    BAD("EXPIRE=1970/04/30", AC_DEF_FORMAT, 1);
    BAD("EXPIRE=1970-04/30", AC_DEF_FORMAT, 1);
    BAD("EXPIRE=99999", AC_DEF_FORMAT, 1);
    src.index = NULL;
    BAD("GROUP=staff", AC_DEF_MISSING, 1);
    src.file = S("GROUPS=\nCREATE_MAIL_SPOOL=no\nEXPIRE=1970-01-01\nINACTIVE=-1\nSHELL=");
    WARD_CHECK(!ac_user_defaults_read(&src, &d, NULL) && d.inactive == -1 && !d.create_mail);
    ac_scratch bad = {0};
    bad.used[AC_GROUP] = AC_ROWS + 1;
    src.index = &bad;
    WARD_CHECK(ac_user_defaults_read(&src, &d, NULL) == AC_DEF_ARGUMENT);
    return 0;
}

static int ambiguous(ac_user_source src)
{
    /* The full index rejects conflicting bindings. Also exercise the
     * defaults reader defensively with isolated, hand-built group rows. */
    ac_scratch index;
    ac_span files[AC_TABLES] = {
        S("root:x:0:0:::"), S("root:!:::::::"), S("root:x:0:\nstaff:x:10:\nalias:x:10:"), {0}};
    WARD_CHECK(ac_index_files(files, 0, 1, &index).error == AC_DUPLICATE);
    src.index = &index;
    ac_user_defaults d;
    ac_user_issue issue;
    ac_user_result result;
    char out[64];
    const char before[64] = "unchanged";
    memcpy(out, before, sizeof(out));
    const ac_ref staff = {.name = S("staff"), .id = 10};
    const ac_ref conflicts[] = {{.name = S("alias"), .id = 10},
                                {.name = S("staff"), .id = 20},
                                {.name = S("10"), .id = 20}};
    for (size_t i = 0; i < sizeof(conflicts) / sizeof(conflicts[0]); ++i) {
        for (size_t reverse = 0; reverse < 2; ++reverse) {
            index.used[AC_GROUP] = 3;
            index.rows[AC_GROUP][0] = (ac_ref){.name = S("root"), .id = 0};
            index.rows[AC_GROUP][1 + reverse] = staff;
            index.rows[AC_GROUP][2 - reverse] = conflicts[i];
            const ac_span cases[] = {S("GROUP=staff"), S("GROUP=10"), S("GROUPS=root,staff"),
                                     S("GROUPS=0,10")};
            for (size_t j = 0; j < sizeof(cases) / sizeof(cases[0]); ++j) {
                src.file = cases[j];
                WARD_CHECK(ac_user_defaults_read(&src, &d, &issue) == AC_DEF_CONFLICT);
                WARD_CHECK(issue.line == 1 && issue.key == (j < 2 ? AC_UD_GROUP : AC_UD_GROUPS) &&
                           !d.source && !d.group_count && !d.groups[0]);
                WARD_CHECK(ac_user_defaults_command(&src, SHOW, out, sizeof(out), &result, NULL) ==
                           AC_DEF_CONFLICT);
                WARD_CHECK(!result.action && !result.length && !memcmp(out, before, sizeof(out)));
            }
            src.file = S("GROUP=root");
            WARD_CHECK(ac_user_defaults_command(&src, CMD(S("-gstaff")), out, sizeof(out), &result,
                                                &issue) == AC_DEF_CONFLICT);
            WARD_CHECK(issue.argument == 3 && issue.key == AC_UD_GROUP && !result.length);
            WARD_CHECK(ac_user_defaults_command(&src, CMD(S("--gid=10")), out, sizeof(out), &result,
                                                NULL) == AC_DEF_CONFLICT);
            WARD_CHECK(!result.action && !memcmp(out, before, sizeof(out)));
        }
    }
    src.file = S("GROUPS=20");
    WARD_CHECK(ac_user_defaults_read(&src, &d, NULL) == AC_DEF_CONFLICT);
    index.rows[AC_GROUP][1] = (ac_ref){.name = S("20"), .id = 20};
    WARD_CHECK(!ac_user_defaults_read(&src, &d, NULL) && d.group_count == 1 && d.groups[0] == 20);
    index.rows[AC_GROUP][1].name = S("10-alt");
    src.file = S("GROUP=10-alt\nGROUPS=10");
    WARD_CHECK(!ac_user_defaults_read(&src, &d, NULL) && d.group == 20 && d.group_count == 1 &&
               d.groups[0] == 10);
    index.rows[AC_GROUP][1].id = UINT32_MAX;
    WARD_CHECK(ac_user_defaults_read(&src, &d, NULL) == AC_DEF_ARGUMENT);
    index.rows[AC_GROUP][1] = (ac_ref){.name = {"x", SIZE_MAX}, .id = 20};
    WARD_CHECK(ac_user_defaults_read(&src, &d, NULL) == AC_DEF_ARGUMENT);
    index.rows[AC_GROUP][1].name = (ac_span){NULL, 2};
    WARD_CHECK(ac_user_defaults_read(&src, &d, NULL) == AC_DEF_ARGUMENT);

    files[AC_GROUP] = S("root:x:0:\nstaff:x:10:root\nstaff:x:10:");
    WARD_CHECK(!ac_index_files(files, 0, 1, &index).error);
    src.file = S("GROUP=staff\nGROUPS=10");
    WARD_CHECK(!ac_user_defaults_read(&src, &d, NULL) && d.group == 10 && d.group_count == 1 &&
               d.groups[0] == 10);
    /* The maximum list of distinct numeric keys remains reversible, even
     * when names and GIDs are stored in opposite order to the input. */
    char names[AC_ROWS][16], list[AC_ROWS * 16 + 16] = "GROUPS=";
    size_t length = sizeof("GROUPS=") - 1;
    index.used[AC_GROUP] = AC_ROWS;
    for (size_t i = 0; i < AC_ROWS; ++i) {
        int n = snprintf(names[i], sizeof(names[i]), "%zu", i);
        WARD_CHECK(n > 0 && (size_t)n < sizeof(names[i]));
        index.rows[AC_GROUP][AC_ROWS - 1 - i] = (ac_ref){.name = {names[i], (size_t)n}, .id = i};
        if (i)
            list[length++] = ',';
        memcpy(list + length, names[i], (size_t)n);
        length += (size_t)n;
    }
    src.file = (ac_span){list, length};
    WARD_CHECK(!ac_user_defaults_read(&src, &d, NULL) && d.group_count == AC_ROWS);
    for (size_t i = 0; i < AC_ROWS; ++i)
        WARD_CHECK(d.groups[i] == i);
    memcpy(list + length, ",0", 2);
    src.file.size += 2;
    WARD_CHECK(ac_user_defaults_read(&src, &d, &issue) == AC_DEF_LIMIT &&
               issue.key == AC_UD_GROUPS && !d.group_count);
    memset(&index, 0, sizeof(index));
    return 0;
}

static int operations(ac_user_source src)
{
    ac_user_result r;
    ac_user_issue issue;
    char dest[512];
    memset(dest, '!', sizeof(dest));
    ac_span show = S("GROUP=1000\nGROUPS=\nHOME=/home\nINACTIVE=-1\nEXPIRE=\nSHELL=\n"
                     "SKEL=/etc/skel\nUSRSKEL=/usr/etc/skel\n"
                     "CREATE_MAIL_SPOOL=no\nLOG_INIT=yes\n");
    WARD_CHECK(!ac_user_defaults_command(&src, SHOW, dest, show.size, &r, &issue));
    WARD_CHECK(r.action == AC_UD_SHOW && !r.selected && r.source == 8 && r.login_source == 9 &&
               r.length == show.size && !memcmp(dest, show.data, r.length) &&
               dest[r.length] == '!');
    WARD_CHECK(!ac_user_defaults_command(&src, CMD(S("-gstaff")), dest, sizeof(dest), &r, NULL));
    WARD_CHECK(r.action == AC_UD_EDIT && r.length == 9 && !memcmp(dest, "GROUP=10\n", 9));
    src.file = S(" # keep\r\n\tSHELL = /bin/sh  # old\r\nV_x=do not show\n"
                 "EXPIRE=   # empty\nGROUP=users\nLOG_INIT=no\nHOME=/old");
    ac_span expected =
        S(" # keep\r\n\tSHELL =   # old\r\nV_x=do not show\n"
          "EXPIRE=2028-02-29   # empty\nGROUP=10\nLOG_INIT=no\nHOME=/new\nINACTIVE=0\n");
    WARD_CHECK(!ac_user_defaults_command(&src,
                                         ARGS(S("useradd"), S("--gid"), S("staff"), S("--defaults"),
                                              S("-b/new"), S("--expiredate=2028-02-29"),
                                              S("--shell="), S("-f0")),
                                         dest, expected.size, &r, NULL));
    WARD_CHECK(r.action == AC_UD_EDIT && r.source == 8 && r.login_source == 9 &&
               r.length == expected.size && !memcmp(dest, expected.data, expected.size));
    unsigned all = (1u << AC_UD_GROUP) | (1u << AC_UD_HOME) | (1u << AC_UD_INACTIVE) |
                   (1u << AC_UD_EXPIRE) | (1u << AC_UD_SHELL);
    WARD_CHECK(r.selected == all);
    src.file = (ac_span){dest, r.length};
    ac_user_defaults d;
    WARD_CHECK(!ac_user_defaults_read(&src, &d, NULL) && d.group == 10 && d.inactive == 0 &&
               d.warnings == 1 && d.first_unknown == 3 && !d.values[AC_UD_SHELL].size &&
               MATCH(d.values[AC_UD_HOME], "/new"));
    char next[512];
    WARD_CHECK(!ac_user_defaults_command(&src, ARGS(S("useradd"), S("--defaults")), next,
                                         sizeof(next), &r, NULL));
    show = S("GROUP=10\nGROUPS=\nHOME=/new\nINACTIVE=0\nEXPIRE=2028-02-29\nSHELL=\n"
             "SKEL=/etc/skel\nUSRSKEL=/usr/etc/skel\n"
             "CREATE_MAIL_SPOOL=no\nLOG_INIT=no\n");
    WARD_CHECK(r.action == AC_UD_SHOW && r.length == show.size &&
               !memcmp(next, show.data, r.length));
    WARD_CHECK(!ac_user_defaults_command(&src,
                                         CMD(S("-g"), S("10"), S("-e"), S("2028-02-29"), S("-b"),
                                             S("/new"), S("-f"), S("0"), S("-s"), S("")),
                                         next, sizeof(next), &r, NULL));
    WARD_CHECK(r.selected == all && r.length == expected.size &&
               !memcmp(next, expected.data, r.length));
    src.file = S("EXPIRE=2028-02-29\nSHELL=\nHOME=/new");
    expected = S("EXPIRE=\nSHELL=/bin/bash\nHOME=/site\n");
    WARD_CHECK(!ac_user_defaults_command(
        &src, CMD(S("-e"), S(""), S("-s/bin/bash"), S("--base-dir=/site")), next, sizeof(next), &r,
        NULL));
    WARD_CHECK(r.length == expected.size && !memcmp(next, expected.data, r.length));
    src.file = S("# comment\n");
    expected = S("# comment\nGROUP=4294967294\nHOME=/srv\nINACTIVE=-1\n");
    WARD_CHECK(!ac_user_defaults_command(&src, CMD(S("--inactive=-1"), S("-gmax"), S("-b/srv")),
                                         next, sizeof(next), &r, NULL));
    WARD_CHECK(r.length == expected.size && !memcmp(next, expected.data, r.length));
    return 0;
}

static int failures(ac_user_source src)
{
    ac_user_issue issue;
    ac_user_result r;
    const char before[1024] = "untouched";
    char dest[sizeof(before)];
    memcpy(dest, before, sizeof(dest));
#define REJECT(code, ...)                                                                          \
    do {                                                                                           \
        r = (ac_user_result){.action = AC_UD_EDIT, .length = 1};                                   \
        WARD_CHECK(ac_user_defaults_command(&src, __VA_ARGS__, dest, sizeof(dest), &r, &issue) ==  \
                   (code));                                                                        \
        WARD_CHECK(!r.action && !r.length && !r.selected && !memcmp(dest, before, sizeof(dest)));  \
    } while (0)
    REJECT(AC_DEF_ARGUMENT, NULL, 2);
    REJECT(AC_DEF_ARGUMENT, (ac_span[]){S("useradd")}, 0);
    REJECT(AC_DEF_LIMIT, (ac_span[]){S("useradd")}, 13);
    REJECT(AC_DEF_ARGUMENT, CMD((ac_span){0}));
    REJECT(AC_DEF_LIMIT, CMD(((ac_span){"x", SIZE_MAX})));
    REJECT(AC_DEF_FORMAT, CMD(S("-s/a\0b")));
    WARD_CHECK(issue.argument == 3);
    REJECT(AC_DEF_FORMAT, CMD(S("-s/a\177b")));
    REJECT(AC_DEF_UNSUPPORTED, ARGS(S("groupadd"), S("-D")));
    REJECT(AC_DEF_UNSUPPORTED, CMD(S("account")));
    REJECT(AC_DEF_UNSUPPORTED, CMD(S("-")));
    REJECT(AC_DEF_UNSUPPORTED, CMD(S("-K"), S("UMASK=0000")));
    REJECT(AC_DEF_UNSUPPORTED, CMD(S("--key=UID_MIN=100")));
    REJECT(AC_DEF_UNSUPPORTED, CMD(S("-l")));
    REJECT(AC_DEF_UNSUPPORTED, CMD(S("--gidX=staff")));
    REJECT(AC_DEF_UNSUPPORTED, CMD(S("-G"), S("users")));
    REJECT(AC_DEF_MISSING, ARGS(S("useradd"), S("-gstaff")));
    REJECT(AC_DEF_MISSING, CMD(S("-b")));
    REJECT(AC_DEF_DUPLICATE, CMD(S("--defaults")));
    REJECT(AC_DEF_DUPLICATE, CMD(S("-gstaff"), S("--gid=10")));
    WARD_CHECK(issue.argument == 4 && issue.key == AC_UD_GROUP);
    REJECT(AC_DEF_MISSING, CMD(S("-g"), S("absent")));
    REJECT(AC_DEF_CONFLICT, CMD(S("-g"), S("123")));
    REJECT(AC_DEF_CONFLICT, CMD(S("-g"), S("ambiguous")));
    REJECT(AC_DEF_FORMAT, CMD(S("--expiredate=2023-02-29")));
    REJECT(AC_DEF_FORMAT, CMD(S("-f"), S("-2")));
    REJECT(AC_DEF_FORMAT, CMD(S("-s"), S("/one\nGROUP=0")));
    REJECT(AC_DEF_FORMAT, CMD(S("-s"), S("/a b")));
    REJECT(AC_DEF_FORMAT, CMD(S("-s"), S("/a#b")));
    REJECT(AC_DEF_FORMAT, CMD(S("-s"), S("relative")));
    REJECT(AC_DEF_FORMAT, CMD(S("-s/bin/sh"), S("--base-dir"), S("/srv/../home")));
    WARD_CHECK(issue.argument == 5 && issue.key == AC_UD_HOME);
    WARD_CHECK(ac_user_defaults_command(&src, SHOW, NULL, 1, &r, NULL) == AC_DEF_ARGUMENT);
    WARD_CHECK(ac_user_defaults_command(&src, SHOW, dest, sizeof(dest), NULL, NULL) ==
               AC_DEF_ARGUMENT);
    WARD_CHECK(ac_user_defaults_command(&src, SHOW, dest, 0, &r, NULL) == AC_DEF_LIMIT);
    WARD_CHECK(ac_user_defaults_command(&src, CMD(S("-g10")), dest, 8, &r, NULL) == AC_DEF_LIMIT);
    WARD_CHECK(!memcmp(dest, before, sizeof(dest)) && !r.action && !r.length);
    src.file = S("GROUP=users\nGROUP=staff");
    REJECT(AC_DEF_DUPLICATE, CMD(S("-gstaff")));
    WARD_CHECK(issue.key == AC_UD_GROUP && issue.line == 2 && issue.previous == 1);
    static char full[AC_LINE_BYTES];
    memset(full, 'a', sizeof(full));
    full[0] = '#';
    src.file = (ac_span){full, sizeof(full)};
    REJECT(AC_DEF_LIMIT, CMD(S("-g10")));
    static char large[AC_LINE_BYTES + 16];
    WARD_CHECK(ac_user_defaults_command(&src, CMD(S("-g10")), large, sizeof(large), &r, NULL) ==
               AC_DEF_LIMIT);
    WARD_CHECK(!large[0] && !memcmp(dest, before, sizeof(dest)));
    return 0;
}

int main(void)
{
    const ac_span files[AC_TABLES] = {
        S("root:x:0:0:::"),
        S("root:!:::::::"),
        S("root:x:0:\nstaff:x:10:\nusers:x:1000:\nmax:x:4294967294:\n123:x:12:\nambiguous:x:123:"),
        {0}};
    ac_scratch index;
    WARD_CHECK(!ac_index_files(files, 0, 0, &index).error);
    ac_defaults login;
    WARD_CHECK(!ac_defaults_parse(S(""), 9, &login, NULL));
    ac_user_source src = {
        .file = {0}, .source = 8, .login = &login, .index = &index, .mail_default = AC_UD_MAIL_NO};
    WARD_CHECK(!reading(src) && !errors(src) && !ambiguous(src) && !operations(src) &&
               !failures(src));
    memset(&index, 0, sizeof(index));
    return 0;
}
