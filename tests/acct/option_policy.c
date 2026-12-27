#include "option_policy.h"
#include "ward_test.h"

#include <string.h>

#define S(text) ((ac_span){text, sizeof(text) - 1})

static int check(const ac_span *argv, size_t argc, acct_rc expected, const char *id, size_t index)
{
    ac_option_result out = {.id = "old",
                            .index = 99,
                            .kind = AC_OPTION_REFUSED,
                            .reason = AC_OPTION_BADNAME,
                            .malformed = 1,
                            .exit_code = 2};
    acct_rc rc = ac_option_policy(argv, argc, &out);
    WARD_CHECK(rc != ACCT_OK && rc == expected && out.index == index);
    if (id) {
        WARD_CHECK(out.id && !strcmp(id, out.id) && out.exit_code == 2);
        WARD_CHECK(out.malformed == (rc == ACCT_FORMAT));
        WARD_CHECK(out.reason >= AC_OPTION_BADNAME && out.reason <= AC_OPTION_SELINUX);
        int disabled = out.reason == AC_OPTION_SUBIDS || out.reason == AC_OPTION_SELINUX;
        WARD_CHECK(out.kind == (disabled ? AC_OPTION_DISABLED : AC_OPTION_REFUSED));
        if (!out.malformed)
            WARD_CHECK(rc == (disabled ? ACCT_UNSUPPORTED : ACCT_DENIED));
    } else {
        WARD_CHECK(!out.id && !out.exit_code && !out.malformed && out.kind == AC_OPTION_NONE &&
                   out.reason == AC_OPTION_NO_REASON);
    }
    return 0;
}

#define CASE(status, key, at, ...)                                                                 \
    do {                                                                                           \
        const ac_span args[] = {__VA_ARGS__};                                                      \
        WARD_CHECK(!check(args, sizeof(args) / sizeof(*args), status, key, at));                   \
    } while (0)
#define MISS(...) CASE(ACCT_NOT_FOUND, NULL, 0, __VA_ARGS__)

static int values(void)
{
    /* Each of these consumes a flag-shaped argument or a marker as data. */
    MISS(S("useradd"), S("-b"), S("--badname"), S("name"));
    MISS(S("useradd"), S("-c-o"), S("name"));
    MISS(S("useradd"), S("--comment=--badname"), S("name"));
    MISS(S("usermod"), S("-f"), S("-b"), S("name"));
    MISS(S("groupmod"), S("-aU"), S("-o"), S("name"));
    MISS(S("groupmod"), S("--users"), S("--non-unique"), S("name"));
    MISS(S("groupadd"), S("-U"), S("-o"), S("team"));
    MISS(S("chpasswd"), S("-s"), S("-m"));
    MISS(S("chpasswd"), S("-c"), S("--md5"));
    MISS(S("groupdel"), S("-R"), S("--force"), S("base"));
    MISS(S("userdel"), S("--root"), S("-Z"), S("name"));
    MISS(S("usermod"), S("--prefix"), S("-v"), S("name"));
    MISS(S("useradd"), S("-P"), S("--selinux-range"), S("name"));
    MISS(S("useradd"), S("--password"), S("-o"), S("name"));
    MISS(S("groupadd"), S("-p"), S("--non-unique"), S("name"));
    MISS(S("groupmod"), S("-p-o"), S("name"));
    MISS(S("useradd"), S("-k"), S("-F"), S("name"));
    MISS(S("useradd"), S("--skel"), S("-Z"), S("name"));
    CASE(ACCT_DENIED, "useradd.18", 3, S("useradd"), S("-c"), S("--"), S("-o"), S("name"));
    CASE(ACCT_DENIED, "groupmod.05", 3, S("groupmod"), S("-aU"), S("-o"), S("-o"), S("name"));
    CASE(ACCT_UNSUPPORTED, "usermod.20", 1, S("usermod"), S("-v"), S("--badname"), S("name"));
    CASE(ACCT_UNSUPPORTED, "usermod.21", 1, S("usermod"), S("-V12-99"), S("name"));
    CASE(ACCT_UNSUPPORTED, "usermod.22", 2, S("usermod"), S("name"), S("--add-subgids=12-99"));
    CASE(ACCT_UNSUPPORTED, "usermod.23", 1, S("usermod"), S("-W1-5"), S("name"));
    CASE(ACCT_UNSUPPORTED, "useradd.26", 1, S("useradd"), S("-Zexample"), S("name"));
    CASE(ACCT_UNSUPPORTED, "useradd.27", 1, S("useradd"), S("--selinux-range=a=b"), S("name"));
    CASE(ACCT_UNSUPPORTED, "userdel.06", 1, S("userdel"), S("-Z"), S("name"));
    CASE(ACCT_DENIED, "userdel.01", 2, S("userdel"), S("-r"), S("-f"), S("name"));
    CASE(ACCT_DENIED, "usermod.02", 4, S("usermod"), S("--lock"), S("--move-home"), S("-U"),
         S("-b"));
    CASE(ACCT_DENIED, "useradd.01", 2, S("useradd"), S("--defaults"), S("--badname"));
    return 0;
}

static int grammar(void)
{
    MISS(S("useradd"), S("--create-home"), S("-m"), S("--"), S("--badname"));
    MISS(S("usermod"), S("-m"), S("-d"), S("/home/example"), S("name"));
    MISS(S("groupadd"), S("-f"), S("--force"), S("base"));
    MISS(S("userdel"), S("--"), S("-f"));
    MISS(S("groupdel"), S("-"), S("--"), S("--force"));
    MISS(S("groupmod"), S("--help"), S("-o"));
    MISS(S("groupmod"), S("--non-unique"), S("-h"));
    MISS(S("pwck"), S("-r"), S("-s"));
    MISS(S("chage"), S("-m"), S("1"), S("-W"), S("2"));
    MISS(S("newusers"), S("--badname"));
    MISS(S("not-userdel"), S("--force"));
    MISS(S("/bin/useradd"), S("-o"));
    MISS(S("userdel"), S(""));
    CASE(ACCT_UNSUPPORTED, NULL, 0, S("groupadd"), S("--not-known"), S("-o"));
    CASE(ACCT_UNSUPPORTED, NULL, 0, S("useradd"), S("--badnameX"));
    CASE(ACCT_UNSUPPORTED, NULL, 0, S("userdel"), S("--for"));
    CASE(ACCT_UNSUPPORTED, NULL, 0, S("pwck"), S("-P"), S("--badname"));
    CASE(ACCT_FORMAT, NULL, 0, S("groupadd"), S("-oX"));
    CASE(ACCT_FORMAT, NULL, 0, S("groupdel"), S("--force="));
    CASE(ACCT_FORMAT, NULL, 0, S("userdel"), S("--selinux-user=unexpected"));
    CASE(ACCT_FORMAT, NULL, 0, S("groupmod"), S("-aU"));
    CASE(ACCT_FORMAT, NULL, 0, S("chpasswd"), S("--md5"), S("-s"));
    CASE(ACCT_FORMAT, "usermod.12", 1, S("usermod"), S("-o"), S("--non-unique"));
    CASE(ACCT_FORMAT, "usermod.20", 1, S("usermod"), S("-v"), S("1-2"), S("-w"), S("1-3"));
    CASE(ACCT_FORMAT, "userdel.06", 1, S("userdel"), S("-Z"), S("--force"), S("name"));
    CASE(ACCT_FORMAT, "useradd.26", 1, S("useradd"), S("-Z"));
    CASE(ACCT_FORMAT, "usermod.24", 1, S("usermod"), S("--selinux-user="));
    CASE(ACCT_FORMAT, "useradd.27", 1, S("useradd"), S("--selinux-range"), S(""));
    CASE(ACCT_FORMAT, "usermod.25", 1, S("usermod"), S("--selinux-range"), S(""), S("--"));
    CASE(ACCT_FORMAT, "chpasswd.04", 2, S("chpasswd"), S("-e"), S("--md5"), S("-m"));
    CASE(ACCT_DENIED, "chpasswd.04", 2, S("chpasswd"), S("--encrypted"), S("--md5"));
    return 0;
}

static int limits(void)
{
    WARD_CHECK(ac_option_policy(NULL, 0, NULL) == ACCT_INVALID);
    WARD_CHECK(!check(NULL, 2, ACCT_INVALID, NULL, 0));
    ac_span args[AC_CMD_ARGS] = {S("useradd"), S("-o")};
    WARD_CHECK(!check(args, 0, ACCT_INVALID, NULL, 0));
    WARD_CHECK(!check(args, AC_CMD_ARGS + 1, ACCT_LIMIT, NULL, 0));
    WARD_CHECK(!check(args, 3, ACCT_INVALID, NULL, 0));
    for (size_t i = 2; i < AC_CMD_ARGS; i++)
        args[i] = S("name");
    WARD_CHECK(!check(args, AC_CMD_ARGS, ACCT_DENIED, "useradd.18", 1));
    char bounded[] = {'u', 's', 'e', 'r', 'm', 'o', 'd', '-', 'b'};
    ac_span raw[] = {{bounded, 7}, {bounded + 7, 2}};
    WARD_CHECK(!check(raw, 2, ACCT_DENIED, "usermod.02", 1));
    static char full[AC_LINE_BYTES];
    memset(full, 'x', sizeof(full));
    args[2] = (ac_span){full, sizeof(full) - args[0].size - args[1].size};
    WARD_CHECK(!check(args, 3, ACCT_DENIED, "useradd.18", 1));
    ++args[2].size;
    WARD_CHECK(!check(args, 3, ACCT_LIMIT, NULL, 0));
    args[2] = (ac_span){"", SIZE_MAX};
    WARD_CHECK(!check(args, 3, ACCT_LIMIT, NULL, 0));
    CASE(ACCT_FORMAT, NULL, 0, S("userdel"), S("-f"), S("--"), S("bad\0value"));
    CASE(ACCT_FORMAT, NULL, 0, S("usermod"), S("-Z"), S("a\0b"));
    WARD_CHECK(ac_cmd_option_arity(S("groupmod"), S("--append")) == 0);
    WARD_CHECK(ac_cmd_option_arity(S("groupmod"), S("-aU")) == 1);
    WARD_CHECK(ac_cmd_option_arity(S("useradd"), S("-b")) == 1);
    WARD_CHECK(ac_cmd_option_arity(S("usermod"), S("-b")) < 0);
    WARD_CHECK(ac_cmd_option_arity(S("userdel"), S("")) < 0);
    return 0;
}

int main(void)
{
    WARD_CHECK(!values() && !grammar() && !limits());
    return 0;
}
