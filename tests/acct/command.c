#include "command.h"
#include "ward_test.h"

#include <string.h>

#define S(s) ((ac_span){(s), sizeof(s) - 1})
#define PARSE(...)                                                                                 \
    ac_cmd_parse((ac_span[]){__VA_ARGS__}, sizeof((ac_span[]){__VA_ARGS__}) / sizeof(ac_span), &r)
#define REJECT(code, ...)                                                                          \
    do {                                                                                           \
        WARD_CHECK(PARSE(__VA_ARGS__) == (code));                                                  \
        WARD_CHECK(r.kind == AC_CMD_NONE && !r.count && !r.target.data &&                          \
                   !r.changes[0].name.data);                                                       \
    } while (0)

static int same(ac_span a, ac_span b)
{
    return a.size == b.size && (!a.size || !memcmp(a.data, b.data, a.size));
}

/* A supported control for the same tool prevents an unknown command, absent
 * operand or unbound creation from accounting for an unsupported result. */
static size_t control(ac_span tool, ac_span *args)
{
    if (same(tool, S("pwck")) || same(tool, S("grpck"))) {
        args[0] = S("-r");
        return 1;
    }
    size_t n = 0;
    if (same(tool, S("chage")))
        args[n++] = S("-l");
    if (same(tool, S("groupadd")) || same(tool, S("groupmod")))
        args[n++] = S("-g43");
    if (same(tool, S("groupmod"))) {
        args[n++] = S("-U");
        args[n++] = S("member");
    }
    if (same(tool, S("gpasswd")))
        args[n++] = S("-Mmember");
    if (same(tool, S("useradd")) || same(tool, S("usermod")))
        args[n++] = S("-u42");
    if (same(tool, S("usermod")))
        args[n++] = S("-d/fixture/home");
    args[n++] = S("test");
    return n;
}

static int bound_error(const ac_span *argv, size_t argc, acct_rc expected)
{
    const ac_cmd_request empty_request = {0};
    const ac_cmd_binding empty_binding = {0};
    ac_cmd_request r = {.kind = AC_CMD_EDIT,
                        .tool = AC_TOOL_GROUPDEL,
                        .scope = ACCT_GROUPS,
                        .role = ACCT_ADMIN,
                        .target = S("stale"),
                        .count = 1,
                        .changes = {{.kind = AC_GROUP_DROP, .name = S("stale")}},
                        .days = {"1", "2"}};
    ac_cmd_binding b = {.next = 1,
                        .default_group = 1,
                        .group_force = 1,
                        .no_log_init = 1,
                        .range_min = 42,
                        .range_max = 43,
                        .length = 1,
                        .group = "g"};
    WARD_CHECK(ac_cmd_parse_bound(argv, argc, &r, &b) == expected);
    WARD_CHECK(r.kind == AC_CMD_NONE && !r.tool && !r.scope && !r.role && !r.count &&
               !r.target.data && !r.target.size && !r.iso8601 && !r.quiet && !r.sort);
    WARD_CHECK(!memcmp(r.days, empty_request.days, sizeof(r.days)));
    for (size_t i = 0; i < ACCT_BATCH_MAX; ++i) {
        const ac_change *c = &r.changes[i];
        WARD_CHECK(!c->kind && !c->name.data && !c->name.size && !c->value.data && !c->value.size &&
                   !c->id && !c->primary && !c->field);
    }
    WARD_CHECK(!b.next && !b.default_group && !b.system && !b.no_home && !b.no_group &&
               !b.own_group && !b.base && !b.no_log_init && !b.group_force && !b.range_min &&
               !b.range_max && !b.length && !memcmp(b.group, empty_binding.group, sizeof(b.group)));
    return 0;
}

static int rejected(const ac_span *argv, size_t argc)
{
    return bound_error(argv, argc, ACCT_UNSUPPORTED);
}

static int unmapped(void)
{
    /* Explicit cases, independently compared with commands.tsv. Empty strings
     * denote no short spelling or no operand. All values are inert literals. */
#define REJECT_CASE(id, opt, full, arg)                                                            \
    {                                                                                              \
        id, {S(opt), S(full)}, S(arg),                                                             \
        {                                                                                          \
            S(opt arg), S(full "=" arg)                                                            \
        }                                                                                          \
    }
    const struct {
        const char *id;
        ac_span flags[2], value, joined[2];
    } cases[] = {
        REJECT_CASE("chage.09", "-R", "--root", "/fixture"),
        REJECT_CASE("chage.10", "-P", "--prefix", "/fixture"),
        REJECT_CASE("gpasswd.04", "-Q", "--root", "/fixture"),
        REJECT_CASE("gpasswd.05", "-r", "--remove-password", ""),
        REJECT_CASE("gpasswd.06", "-R", "--restrict", ""),
        REJECT_CASE("groupadd.05", "-o", "--non-unique", ""),
        REJECT_CASE("groupadd.06", "-p", "--password", "ignored"),
        REJECT_CASE("groupadd.08", "-R", "--root", "/fixture"),
        REJECT_CASE("groupadd.09", "-P", "--prefix", "/fixture"),
        REJECT_CASE("groupdel.01", "-f", "--force", ""),
        REJECT_CASE("groupdel.03", "-R", "--root", "/fixture"),
        REJECT_CASE("groupdel.04", "-P", "--prefix", "/fixture"),
        REJECT_CASE("groupmod.05", "-o", "--non-unique", ""),
        REJECT_CASE("groupmod.06", "-p", "--password", "ignored"),
        REJECT_CASE("groupmod.07", "-R", "--root", "/fixture"),
        REJECT_CASE("groupmod.08", "-P", "--prefix", "/fixture"),
        REJECT_CASE("grpck.03", "-R", "--root", "/fixture"),
        REJECT_CASE("pwck.01", "", "--badname", ""),
        REJECT_CASE("pwck.05", "-R", "--root", "/fixture"),
        REJECT_CASE("useradd.01", "", "--badname", ""),
        REJECT_CASE("useradd.08", "-F", "--add-subids-for-system", ""),
        REJECT_CASE("useradd.12", "-k", "--skel", "/fixture/skel"),
        REJECT_CASE("useradd.15", "-m", "--create-home", ""),
        REJECT_CASE("useradd.18", "-o", "--non-unique", ""),
        REJECT_CASE("useradd.19", "-p", "--password", "ignored"),
        REJECT_CASE("useradd.21", "-R", "--root", "/fixture"),
        REJECT_CASE("useradd.22", "-P", "--prefix", "/fixture"),
        REJECT_CASE("useradd.26", "-Z", "--selinux-user", "test_u"),
        REJECT_CASE("useradd.27", "", "--selinux-range", "s0"),
        REJECT_CASE("userdel.01", "-f", "--force", ""),
        REJECT_CASE("userdel.03", "-r", "--remove", ""),
        REJECT_CASE("userdel.04", "-R", "--root", "/fixture"),
        REJECT_CASE("userdel.05", "-P", "--prefix", "/fixture"),
        REJECT_CASE("userdel.06", "-Z", "--selinux-user", ""),
        REJECT_CASE("usermod.02", "-b", "--badname", ""),
        REJECT_CASE("usermod.10", "-L", "--lock", ""),
        REJECT_CASE("usermod.11", "-m", "--move-home", ""),
        REJECT_CASE("usermod.12", "-o", "--non-unique", ""),
        REJECT_CASE("usermod.13", "-p", "--password", "ignored"),
        REJECT_CASE("usermod.15", "-R", "--root", "/fixture"),
        REJECT_CASE("usermod.16", "-P", "--prefix", "/fixture"),
        REJECT_CASE("usermod.19", "-U", "--unlock", ""),
        REJECT_CASE("usermod.20", "-v", "--add-subuids", "1000-1005"),
        REJECT_CASE("usermod.21", "-V", "--del-subuids", "1000-1005"),
        REJECT_CASE("usermod.22", "-w", "--add-subgids", "1000-1005"),
        REJECT_CASE("usermod.23", "-W", "--del-subgids", "1000-1005"),
        REJECT_CASE("usermod.24", "-Z", "--selinux-user", "test_u"),
        REJECT_CASE("usermod.25", "", "--selinux-range", "s0"),
    };
#undef REJECT_CASE
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        const char *dot = strchr(cases[i].id, '.');
        WARD_CHECK(dot);
        ac_span tool = {cases[i].id, (size_t)(dot - cases[i].id)};
        ac_span base[AC_CMD_ARGS] = {tool};
        size_t count = 1 + control(tool, base + 1);
        ac_cmd_request r;
        ac_cmd_binding b;
        WARD_CHECK(!ac_cmd_parse_bound(base, count, &r, &b) && r.kind != AC_CMD_NONE);
        for (size_t j = 0; j < 2; ++j) {
            ac_span flag = cases[i].flags[j];
            if (!flag.size)
                continue;
            ac_span args[AC_CMD_ARGS] = {tool, flag};
            /* Last token guarantees a missing value cannot consume the target. */
            base[count] = flag;
            WARD_CHECK(!rejected(base, count + 1));
            if (cases[i].value.size) {
                args[2] = cases[i].value;
                WARD_CHECK(!rejected(args, 3 + control(tool, args + 3)));
                args[1] = cases[i].joined[j];
            }
            WARD_CHECK(!rejected(args, 2 + control(tool, args + 2)));
            if (same(tool, S("gpasswd")) && !cases[i].value.size) {
                /* -r and -R are standalone modes, independent of -M. */
                ac_span alone[] = {tool, flag, S("test")};
                WARD_CHECK(!rejected(alone, 3));
            }
        }
    }
    return 0;
}

static int force_group(void)
{
    ac_cmd_request r;
    ac_cmd_binding b;
    const ac_span automatic[] = {S("groupadd"), S("-f"), S("A_2-team$")};
    const ac_span exact[] = {S("groupadd"), S("staff"), S("--gid=42"), S("--force")};
    WARD_CHECK(!ac_cmd_takes_next(S("groupadd"), S("-f")) &&
               !ac_cmd_takes_next(S("groupadd"), S("--force")));
    WARD_CHECK(!ac_cmd_parse_bound(automatic, 3, &r, &b));
    WARD_CHECK(r.tool == AC_TOOL_GROUPADD && r.kind == AC_CMD_EDIT && r.role == ACCT_ADMIN &&
               r.scope == ACCT_GROUPS && r.count == 1 && r.changes[0].kind == AC_GROUP_CREATE &&
               same(r.changes[0].name, automatic[2]) && r.changes[0].id == UINT64_MAX &&
               b.group_force && b.next && !b.system);
    WARD_CHECK(!ac_cmd_parse_bound(exact, 4, &r, &b));
    WARD_CHECK(r.count == 1 && same(r.target, S("staff")) && r.changes[0].id == 42 &&
               b.group_force && !b.next);
    WARD_CHECK(!ac_cmd_parse_bound(exact, 3, &r, &b) && !b.group_force);
    const ac_span members[] = {S("groupadd"), S("-f"), S("-U"), S("b,a"), S("staff")};
    WARD_CHECK(!ac_cmd_parse_bound(members, 5, &r, &b));
    WARD_CHECK(b.group_force && b.next && r.count == 2 && r.changes[0].kind == AC_GROUP_CREATE &&
               r.changes[0].id == UINT64_MAX && r.changes[1].kind == AC_GROUP_MEMBERS &&
               same(r.changes[1].value, S("b,a")) && same(r.changes[0].name, members[4]) &&
               same(r.changes[1].name, members[4]));
    const ac_span narrow[] = {S("groupadd"), S("-KGID_MIN=10"), S("--force"), S("staff")};
    WARD_CHECK(!ac_cmd_parse_bound(narrow, 4, &r, &b) && r.count == 1 && b.group_force && b.next &&
               b.range_min == 10 && !b.range_max);
    const ac_span combined[] = {S("groupadd"),   S("--users=b,a"), S("--key=GID_MAX=42"),
                                S("staff"),      S("-g42"),        S("-K"),
                                S("GID_MIN=10"), S("--force")};
    WARD_CHECK(!ac_cmd_parse_bound(combined, 8, &r, &b));
    WARD_CHECK(b.group_force && !b.next && b.range_min == 10 && b.range_max == 42 && r.count == 2 &&
               r.changes[0].kind == AC_GROUP_CREATE && r.changes[0].id == 42 &&
               r.changes[1].kind == AC_GROUP_MEMBERS && same(r.changes[1].value, S("b,a")));
    const ac_span empty[] = {S("groupadd"), S("--users="), S("--force"), S("staff")};
    WARD_CHECK(!ac_cmd_parse_bound(empty, 4, &r, &b) && r.count == 2 && b.group_force &&
               !b.range_min && !b.range_max && r.changes[1].kind == AC_GROUP_MEMBERS &&
               !r.changes[1].value.size);
    REJECT(ACCT_UNSUPPORTED, S("groupadd"), S("-f"), S("-g42"), S("staff"));
    REJECT(ACCT_UNSUPPORTED, S("groupadd"), S("--force"), S("staff"));
    REJECT(ACCT_UNSUPPORTED, S("groupadd"), S("-g42"), S("-f"), S("-Ua"), S("staff"));
#define BAD_FORCE(code, ...)                                                                       \
    WARD_CHECK(!bound_error((ac_span[]){S("groupadd"), __VA_ARGS__},                               \
                            sizeof((ac_span[]){S("groupadd"), __VA_ARGS__}) / sizeof(ac_span),     \
                            code))
    BAD_FORCE(ACCT_FORMAT, S("-f"), S("--force"), S("staff"));
    BAD_FORCE(ACCT_FORMAT, S("-f"));
    BAD_FORCE(ACCT_FORMAT, S("-f"), S("staff"), S("-g"));
    BAD_FORCE(ACCT_FORMAT, S("-g-1"), S("--force"), S("staff"));
    BAD_FORCE(ACCT_LIMIT, S("--force"), S("-g4294967295"), S("staff"));
    BAD_FORCE(ACCT_UNSUPPORTED, S("--force=yes"), S("staff"));
    BAD_FORCE(ACCT_UNSUPPORTED, S("-fr"), S("staff"));
    BAD_FORCE(ACCT_FORMAT, S("-f"), S("staff"), S("-U"));
    BAD_FORCE(ACCT_FORMAT, S("-f"), S("-Ua,a"), S("staff"));
    BAD_FORCE(ACCT_FORMAT, S("-f"), S("--users=a,,b"), S("staff"));
    BAD_FORCE(ACCT_FORMAT, S("--users="), S("--force"), S("-Ub"), S("staff"));
    BAD_FORCE(ACCT_FORMAT, S("--force"), S("-U"), S("a"), S("-g42"), S("0042"));
    const ac_span sys[] = {S("groupadd"), S("-f"), S("-r"), S("staff")};
    WARD_CHECK(!ac_cmd_parse_bound(sys, 4, &r, &b) && b.group_force && b.system && b.next);
    const ac_span specified[] = {S("groupadd"), S("--system"), S("--users=a"),
                                 S("--force"),  S("--gid=42"), S("staff")};
    WARD_CHECK(!ac_cmd_parse_bound(specified, 6, &r, &b) && b.system && b.group_force && !b.next &&
               r.count == 2 && r.changes[0].id == 42 && r.changes[1].kind == AC_GROUP_MEMBERS);
    REJECT(ACCT_UNSUPPORTED, S("groupadd"), S("-r"), S("-f"), S("staff"));
    BAD_FORCE(ACCT_FORMAT, S("-f"), S("-r"), S("-KGID_MIN=10"), S("staff"));
    BAD_FORCE(ACCT_FORMAT, S("--system"), S("--force"), S("-r"), S("staff"));
    BAD_FORCE(ACCT_UNSUPPORTED, S("-f"), S("-KUID_MIN=10"), S("staff"));
    BAD_FORCE(ACCT_FORMAT, S("-f"), S("-KGID_MIN=10"), S("--key=GID_MIN=12"), S("staff"));
    BAD_FORCE(ACCT_FORMAT, S("-KGID_MIN=12"), S("--force"), S("-KGID_MAX=11"), S("staff"));
    BAD_FORCE(ACCT_UNSUPPORTED, S("-f"), S("-o"), S("-g42"), S("staff"));
    BAD_FORCE(ACCT_DENIED, S("-f"), S("root"));
    const ac_span bad[] = {S("42"),  S("000"), S("a.b"),  S("a$b"),   S("$"),    S("a b"),
                           S("a/b"), S("a:b"), S("-bad"), S("a\x7f"), S("a\xff")};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i)
        BAD_FORCE(ACCT_FORMAT, S("--force"), S("--"), bad[i]);
#undef BAD_FORCE
    return 0;
}

static int users(void)
{
    ac_cmd_request r;
    WARD_CHECK(!PARSE(S("useradd"), S("-u42"), S("--gid=5"), S("-e"), S("2024-02-29"), S("-f"),
                      S("2"), S("--"), S("test")));
    WARD_CHECK(r.kind == AC_CMD_EDIT && r.scope == ACCT_ACCOUNTS && r.role == ACCT_ADMIN &&
               r.count == 3 && same(r.target, S("test")));
    WARD_CHECK(r.changes[0].kind == AC_USER_CREATE && r.changes[0].id == 42 &&
               r.changes[0].primary == 5);
    WARD_CHECK(r.changes[1].kind == AC_USER_AGE && r.changes[1].field == 7 &&
               same(r.changes[1].value, S("2")));
    WARD_CHECK(r.changes[2].kind == AC_USER_AGE && r.changes[2].field == 8 &&
               same(r.changes[2].value, S("19782")));
    WARD_CHECK(!PARSE(S("usermod"), S("test"), S("-l"), S("next"), S("-u"), S("43"), S("-g"),
                      S("7"), S("--inactive=-1"), S("--expiredate=1234")));
    WARD_CHECK(r.count == 5 && r.changes[0].kind == AC_USER_ID && r.changes[0].id == 43 &&
               r.changes[1].kind == AC_USER_PRIMARY && r.changes[1].id == 7);
    WARD_CHECK(r.changes[2].field == 7 && !r.changes[2].value.size && r.changes[3].field == 8 &&
               same(r.changes[3].value, S("1234")));
    WARD_CHECK(r.changes[4].kind == AC_USER_NAME && same(r.changes[4].value, S("next")));
    for (size_t i = 0; i < r.count; ++i)
        WARD_CHECK(same(r.changes[i].name, S("test")));
    WARD_CHECK(!PARSE(S("userdel"), S("test")) && r.count == 1 &&
               r.changes[0].kind == AC_USER_DROP);
    WARD_CHECK(!PARSE(S("useradd"), S("--uid"), S("4294967294"), S("-g0"), S("test")));
    WARD_CHECK(r.changes[0].id == UINT32_MAX - 1 && !r.changes[0].primary);
    REJECT(ACCT_UNSUPPORTED, S("useradd"), S("test"));
    REJECT(ACCT_UNSUPPORTED, S("useradd"), S("-u8"), S("-gteam"), S("test"));
    REJECT(ACCT_LIMIT, S("useradd"), S("-u4294967295"), S("-g0"), S("test"));
    REJECT(ACCT_LIMIT, S("usermod"), S("--gid=4294967296"), S("test"));
    REJECT(ACCT_FORMAT, S("usermod"), S("-u-1"), S("test"));
    REJECT(ACCT_FORMAT, S("usermod"), S("--uid="), S("test"));
    REJECT(ACCT_FORMAT, S("usermod"), S("-u1"), S("--uid=4"), S("test"));
    REJECT(ACCT_FORMAT, S("usermod"), S("-u1"), S("-l"), S("bad:name"), S("test"));
    REJECT(ACCT_FORMAT, S("usermod"), S("test"), S("-u"));
    REJECT(ACCT_FORMAT, S("usermod"), S("-u"), S("--"), S("test"));
    REJECT(ACCT_UNSUPPORTED, S("usermod"), S("-p"), S("ignored"), S("test"));
    REJECT(ACCT_UNSUPPORTED, S("useradd"), S("-m"), S("test"));
    REJECT(ACCT_UNSUPPORTED, S("useradd"), S("-R"), S("root"), S("test"));
    REJECT(ACCT_UNSUPPORTED, S("userdel"), S("-r"), S("test"));
    REJECT(ACCT_UNSUPPORTED, S("userdel"), S("--force"), S("test"));
    REJECT(ACCT_FORMAT, S("userdel"), S("a"), S("b"));
    REJECT(ACCT_FORMAT, S("userdel"), S("--"), S("-a"));
    REJECT(ACCT_FORMAT, S("userdel"), S("x/y"));
    REJECT(ACCT_FORMAT, S("userdel"), S(".."));
    return 0;
}

static int groups(void)
{
    ac_cmd_request r;
    WARD_CHECK(!PARSE(S("groupadd"), S("staff"), S("-g"), S("42"), S("-U"), S("a,b")));
    WARD_CHECK(r.count == 2 && r.scope == ACCT_GROUPS && r.role == ACCT_ADMIN &&
               r.changes[0].kind == AC_GROUP_CREATE && r.changes[0].id == 42 &&
               r.changes[1].kind == AC_GROUP_MEMBERS && same(r.changes[1].value, S("a,b")));
    WARD_CHECK(!PARSE(S("groupmod"), S("--new-name=next"), S("--gid=15"), S("--users=a"), S("g")));
    WARD_CHECK(r.count == 3 && r.changes[0].kind == AC_GROUP_ID && r.changes[0].id == 15 &&
               r.changes[1].kind == AC_GROUP_MEMBERS && r.changes[2].kind == AC_GROUP_NAME &&
               same(r.changes[2].value, S("next")));
    WARD_CHECK(!PARSE(S("groupdel"), S("g")) && r.changes[0].kind == AC_GROUP_DROP);
    WARD_CHECK(!PARSE(S("gpasswd"), S("--administrators=a,b"), S("--members="), S("g")));
    WARD_CHECK(r.count == 2 && r.changes[0].kind == AC_GROUP_MEMBERS && !r.changes[0].value.size &&
               r.changes[1].kind == AC_GROUP_ADMINS && same(r.changes[1].value, S("a,b")));
    WARD_CHECK(!PARSE(S("gpasswd"), S("-M"), S("a,b"), S("-A"), S(""), S("g")));
    WARD_CHECK(r.count == 2 && !r.changes[1].value.size);
    REJECT(ACCT_FORMAT, S("gpasswd"), S("-M"), S("a,b,a"), S("g"));
    REJECT(ACCT_FORMAT, S("gpasswd"), S("-A"), S("a,,b"), S("g"));
    REJECT(ACCT_FORMAT, S("gpasswd"), S("-A"), S("a,"), S("g"));
    REJECT(ACCT_FORMAT, S("gpasswd"), S("-M"), S("a\nb"), S("g"));
    WARD_CHECK(!PARSE(S("gpasswd"), S("-a"), S("a"), S("g")) && r.count == 1 &&
               r.changes[0].kind == AC_GROUP_ADD_MEMBER && same(r.changes[0].value, S("a")));
    WARD_CHECK(!PARSE(S("gpasswd"), S("--delete=a"), S("g")) &&
               r.changes[0].kind == AC_GROUP_REMOVE_MEMBER);
    REJECT(ACCT_FORMAT, S("gpasswd"), S("-aa"), S("-db"), S("g"));
    REJECT(ACCT_FORMAT, S("gpasswd"), S("-aa"), S("-Ab"), S("g"));
    REJECT(ACCT_FORMAT, S("gpasswd"), S("-aa"), S("-Mb"), S("g"));
    REJECT(ACCT_FORMAT, S("gpasswd"), S("--add=a,b"), S("g"));
    WARD_CHECK(!PARSE(S("useradd"), S("-g8"), S("-u70"), S("-c"), S("A B"), S("a")) &&
               r.changes[1].kind == AC_USER_COMMENT && same(r.changes[1].value, S("A B")));
    WARD_CHECK(!PARSE(S("usermod"), S("--comment="), S("a")) &&
               r.changes[0].kind == AC_USER_COMMENT && !r.changes[0].value.size);
    REJECT(ACCT_FORMAT, S("usermod"), S("-c"), S("bad:field"), S("a"));
    REJECT(ACCT_UNSUPPORTED, S("gpasswd"), S("g"));
    REJECT(ACCT_UNSUPPORTED, S("groupdel"), S("-f"), S("g"));
    REJECT(ACCT_UNSUPPORTED, S("groupadd"), S("g"));
    REJECT(ACCT_FORMAT, S("groupadd"), S("-gnot-an-id"), S("g"));
    REJECT(ACCT_FORMAT, S("groupadd"), S("-g15"), S("-U"), S("a,a"), S("g"));
    return 0;
}

static int append_members(void)
{
    ac_cmd_request r;
    ac_cmd_binding b;
    /* groupmod.01 has no argument. The complete list belongs to -U. */
    WARD_CHECK(!ac_cmd_takes_next(S("groupmod"), S("-a")) &&
               !ac_cmd_takes_next(S("groupmod"), S("--append")) &&
               ac_cmd_takes_next(S("groupmod"), S("-U")) &&
               ac_cmd_takes_next(S("groupmod"), S("--users")));
    WARD_CHECK(!PARSE(S("groupmod"), S("-a"), S("-U"), S("c,b"), S("g")));
    WARD_CHECK(r.tool == AC_TOOL_GROUPMOD && r.kind == AC_CMD_EDIT && r.role == ACCT_ADMIN &&
               r.scope == ACCT_GROUPS && r.count == 1 && same(r.target, S("g")) &&
               r.changes[0].kind == AC_GROUP_APPEND_MEMBERS && same(r.changes[0].name, S("g")) &&
               same(r.changes[0].value, S("c,b")));
    const ac_span reverse[] = {S("groupmod"), S("--users=c,b"), S("--append"), S("g")};
    WARD_CHECK(!ac_cmd_parse_bound(reverse, 4, &r, &b) && !b.group_force && !b.next);
    WARD_CHECK(r.count == 1 && r.changes[0].kind == AC_GROUP_APPEND_MEMBERS &&
               same(r.changes[0].value, S("c,b")));
    WARD_CHECK(!PARSE(S("groupmod"), S("-Uc"), S("-a"), S("g")) && r.count == 1 &&
               r.changes[0].kind == AC_GROUP_APPEND_MEMBERS);
    WARD_CHECK(
        !PARSE(S("groupmod"), S("-nnext"), S("--users=c,b"), S("--append"), S("-g12"), S("g")));
    WARD_CHECK(r.count == 3 && r.changes[0].kind == AC_GROUP_ID && r.changes[0].id == 12 &&
               r.changes[1].kind == AC_GROUP_APPEND_MEMBERS && same(r.changes[1].value, S("c,b")) &&
               r.changes[2].kind == AC_GROUP_NAME && same(r.changes[2].value, S("next")));
    for (size_t i = 0; i < r.count; ++i)
        WARD_CHECK(same(r.changes[i].name, S("g")));
    WARD_CHECK(!PARSE(S("groupmod"), S("-U"), S(""), S("g")) && r.count == 1 &&
               r.changes[0].kind == AC_GROUP_MEMBERS && !r.changes[0].value.size);
    /* -a takes no argument. A sole numeric operand names an existing group. */
    REJECT(ACCT_UNSUPPORTED, S("groupmod"), S("-a42"), S("-Uc"), S("g"));
    REJECT(ACCT_UNSUPPORTED, S("groupmod"), S("--append=42"), S("--users=c"), S("g"));
    REJECT(ACCT_UNSUPPORTED, S("groupmod"), S("--append="), S("-Uc"), S("g"));
    REJECT(ACCT_FORMAT, S("groupmod"), S("-a"), S("42"), S("-U"), S("c"), S("g"));
    REJECT(ACCT_FORMAT, S("groupmod"), S("--append"), S("42"), S("--users=c"), S("g"));
    WARD_CHECK(!PARSE(S("groupmod"), S("-a"), S("42"), S("-Uc")) && same(r.target, S("42")) &&
               same(r.changes[0].name, S("42")));
    WARD_CHECK(!PARSE(S("groupmod"), S("--users=c"), S("--append"), S("0042")) &&
               same(r.target, S("0042")) && same(r.changes[0].name, S("0042")));
    REJECT(ACCT_FORMAT, S("groupadd"), S("-g42"), S("42"));
    REJECT(ACCT_FORMAT, S("groupmod"), S("-n42"), S("g"));
    REJECT(ACCT_FORMAT, S("groupmod"), S("--new-name=042"), S("42"));
    REJECT(ACCT_FORMAT, S("groupmod"), S("-n"), S("42"), S("042"));
    WARD_CHECK(!PARSE(S("groupmod"), S("--new-name=042"), S("042")));
    REJECT(ACCT_FORMAT, S("groupmod"), S("-a"), S("-Uc"), S(""));
    REJECT(ACCT_FORMAT, S("groupadd"), S("-g42"), S("000000000000000000000000042"));
    REJECT(ACCT_FORMAT, S("groupmod"), S("-a"), S("g"));
    REJECT(ACCT_FORMAT, S("groupmod"), S("--append"), S("-U"), S(""), S("g"));
    REJECT(ACCT_FORMAT, S("groupmod"), S("--users="), S("-a"), S("g"));
    REJECT(ACCT_FORMAT, S("groupmod"), S("-a"), S("g"), S("-U"));
    WARD_CHECK(!PARSE(S("groupmod"), S("-a"), S("-Uc"), S("--append"), S("g")) && r.count == 1 &&
               r.changes[0].kind == AC_GROUP_APPEND_MEMBERS);
    WARD_CHECK(!PARSE(S("groupmod"), S("--append"), S("-aU"), S("c,b"), S("g")) && r.count == 1 &&
               r.changes[0].kind == AC_GROUP_APPEND_MEMBERS && same(r.changes[0].value, S("c,b")));
    WARD_CHECK(ac_cmd_takes_next(S("groupmod"), S("-aU")));
    WARD_CHECK(!ac_cmd_takes_next(S("groupadd"), S("-aU")));
    WARD_CHECK(!ac_cmd_takes_next(S("usermod"), S("-aU")));
    WARD_CHECK(!ac_cmd_takes_next(S("groupmod"), S("-aUabc")));
    WARD_CHECK(!PARSE(S("groupmod"), S("-aU"), S("c"), S("-a"), S("g")) && r.count == 1 &&
               r.changes[0].kind == AC_GROUP_APPEND_MEMBERS && same(r.changes[0].value, S("c")));
    REJECT(ACCT_FORMAT, S("groupmod"), S("-aU"), S("a"), S("-aU"), S("b"), S("g"));
    REJECT(ACCT_FORMAT, S("groupmod"), S("-aU"));
    REJECT(ACCT_FORMAT, S("groupmod"), S("-aU"), S(""), S("g"));
    REJECT(ACCT_FORMAT, S("groupmod"), S("-aU"), S("a"), S("-Ub"), S("g"));
    REJECT(ACCT_FORMAT, S("groupmod"), S("-Ub"), S("-aU"), S("a"), S("g"));
    REJECT(ACCT_UNSUPPORTED, S("groupmod"), S("-aUabc"), S("g"));
    REJECT(ACCT_UNSUPPORTED, S("groupmod"), S("--append="), S("-aU"), S("b"), S("g"));
    REJECT(ACCT_UNSUPPORTED, S("groupadd"), S("-aU"), S("a"), S("g"));
    REJECT(ACCT_UNSUPPORTED, S("usermod"), S("-aU"), S("a"), S("g"));
    REJECT(ACCT_FORMAT, S("groupmod"), S("-Uc"), S("-a"), S("--users=b"), S("g"));
    REJECT(ACCT_FORMAT, S("groupmod"), S("-a"), S("-Uc,b,c"), S("g"));
    REJECT(ACCT_FORMAT, S("groupmod"), S("-a"), S("-Uc,,b"), S("g"));
    REJECT(ACCT_FORMAT, S("groupmod"), S("-a"), S("-Uc,"), S("g"));
    REJECT(ACCT_UNSUPPORTED, S("groupadd"), S("-a"), S("-Uc"), S("-g7"), S("g"));
    return 0;
}

static int dates(void)
{
    ac_cmd_request r;
    WARD_CHECK(!PARSE(S("chage"), S("--lastday=1970-01-01"), S("-m0"), S("--maxdays=90"),
                      S("--warndays=7"), S("-I"), S("5"), S("-E"), S("2000-02-29"), S("a")));
    WARD_CHECK(r.count == 6 && r.kind == AC_CMD_EDIT && r.role == ACCT_ADMIN);
    const ac_span expected[] = {S("0"), S("0"), S("90"), S("7"), S("5"), S("11016")};
    for (size_t i = 0; i < r.count; ++i)
        WARD_CHECK(r.changes[i].kind == AC_USER_AGE && r.changes[i].field == i + 3 &&
                   same(r.changes[i].value, expected[i]));
    WARD_CHECK(!PARSE(S("chage"), S("-d"), S("0"), S("-E"), S("-1"), S("a")));
    WARD_CHECK(same(r.changes[0].value, S("0")) && !r.changes[1].value.size);
    WARD_CHECK(!PARSE(S("chage"), S("-M"), S("-1"), S("-E"), S(""), S("a")));
    WARD_CHECK(!r.changes[0].value.size && !r.changes[1].value.size);
    WARD_CHECK(!PARSE(S("chage"), S("-l"), S("--iso8601"), S("a")));
    WARD_CHECK(r.kind == AC_CMD_LIST_AGE && !r.count && r.iso8601 && r.role == ACCT_INSPECT);
    WARD_CHECK(!PARSE(S("chage"), S("-li"), S("a")));
    WARD_CHECK(r.kind == AC_CMD_LIST_AGE && r.iso8601 && r.role == ACCT_INSPECT);
    WARD_CHECK(!PARSE(S("chage"), S("-il"), S("a")));
    WARD_CHECK(r.kind == AC_CMD_LIST_AGE && r.iso8601 && !r.count);
    REJECT(ACCT_FORMAT, S("chage"), S("-l"), S("-il"), S("a"));
    REJECT(ACCT_FORMAT, S("chage"), S("-i"), S("-li"), S("a"));
    REJECT(ACCT_FORMAT, S("chage"), S("-li"), S("--list"), S("a"));
    REJECT(ACCT_FORMAT, S("chage"), S("-li"), S("-M7"), S("a"));
    REJECT(ACCT_FORMAT, S("chage"), S("-il"));
    REJECT(ACCT_UNSUPPORTED, S("pwck"), S("-il"));
    REJECT(ACCT_UNSUPPORTED, S("grpck"), S("-li"));
    REJECT(ACCT_UNSUPPORTED, S("chage"), S("-ili"), S("a"));
    REJECT(ACCT_UNSUPPORTED, S("chage"), S("-liM7"), S("a"));
    REJECT(ACCT_FORMAT, S("chage"), S("--list"), S("-m3"), S("a"));
    REJECT(ACCT_FORMAT, S("chage"), S("-d2100-02-29"), S("a"));
    REJECT(ACCT_FORMAT, S("chage"), S("-d2000-04-31"), S("a"));
    REJECT(ACCT_FORMAT, S("chage"), S("-d2000-00-01"), S("a"));
    REJECT(ACCT_FORMAT, S("chage"), S("-d2000-02-00"), S("a"));
    REJECT(ACCT_FORMAT, S("chage"), S("-d2000-13-01"), S("a"));
    REJECT(ACCT_FORMAT, S("chage"), S("-dXX00-12-01"), S("a"));
    REJECT(ACCT_FORMAT, S("chage"), S("-d1999-99"), S("a"));
    REJECT(ACCT_UNSUPPORTED, S("chage"), S("-d1969-12-31"), S("a"));
    REJECT(ACCT_UNSUPPORTED, S("chage"), S("-i"), S("a"));
    REJECT(ACCT_UNSUPPORTED, S("chage"), S("a"));
    REJECT(ACCT_LIMIT, S("chage"), S("-E9223372036854775808"), S("a"));
    return 0;
}

static int checks(void)
{
    ac_cmd_request r;
    WARD_CHECK(!PARSE(S("pwck"), S("-r")) && r.kind == AC_CMD_CHECK_USERS && !r.count &&
               r.role == ACCT_ADMIN && !r.target.size);
    WARD_CHECK(!PARSE(S("grpck"), S("--read-only")) && r.kind == AC_CMD_CHECK_GROUPS && !r.count &&
               r.role == ACCT_ADMIN && r.scope == ACCT_GROUPS);
    REJECT(ACCT_UNSUPPORTED, S("pwck"), S("-r"), S("file"));
    WARD_CHECK(!PARSE(S("pwck"), S("-s")) && r.sort && r.kind == AC_CMD_EDIT &&
               r.scope == ACCT_ACCOUNTS);
    WARD_CHECK(!PARSE(S("grpck"), S("--sort")) && r.sort && r.kind == AC_CMD_EDIT &&
               r.scope == ACCT_GROUPS);
    REJECT(ACCT_FORMAT, S("pwck"), S("-s"), S("-r"));
    REJECT(ACCT_FORMAT, S("grpck"), S("-S"), S("-s"));
    REJECT(ACCT_UNSUPPORTED, S("pwck"), S("-s"), S("file"));
    REJECT(ACCT_UNSUPPORTED, S("grpck"));
    REJECT(ACCT_UNSUPPORTED, S("grpck"), S("--read-only=yes"));
    WARD_CHECK(!PARSE(S("faillock"), S("--user"), S("a")) && r.kind == AC_CMD_QUERY_FAILURE &&
               !r.count && same(r.target, S("a")) && r.role == ACCT_ADMIN);
    WARD_CHECK(!PARSE(S("faillock"), S("--user"), S("a"), S("--reset")) &&
               r.kind == AC_CMD_RESET_FAILURE && !r.count && r.role == ACCT_ADMIN);
    WARD_CHECK(!PARSE(S("faillock"), S("--reset"), S("--user"), S("a")) &&
               r.kind == AC_CMD_RESET_FAILURE);
    REJECT(ACCT_UNSUPPORTED, S("faillock"));
    REJECT(ACCT_UNSUPPORTED, S("faillock"), S("--reset"));
    REJECT(ACCT_UNSUPPORTED, S("faillock"), S("--dir"), S("dir"), S("--user"), S("a"));
    REJECT(ACCT_UNSUPPORTED, S("faillock"), S("--user"), S("a"), S("--conf=x"));
    REJECT(ACCT_FORMAT, S("faillock"), S("--user"), S("a"), S("--user"), S("b"));
    REJECT(ACCT_FORMAT, S("faillock"), S("--user"), S("a"), S("b"));
    REJECT(ACCT_FORMAT, S("faillock"), S("--user"), S("--reset"));
    REJECT(ACCT_FORMAT, S("faillock"), S("--user"), S(""));
    return 0;
}

static int bounds(void)
{
    ac_cmd_request r;
    WARD_CHECK(ac_cmd_parse(NULL, 1, &r) == ACCT_INVALID);
    WARD_CHECK(ac_cmd_parse(NULL, 0, NULL) == ACCT_INVALID);
    ac_span arg = S("pwck");
    WARD_CHECK(ac_cmd_parse(&arg, 0, &r) == ACCT_INVALID);
    WARD_CHECK(ac_cmd_parse(&arg, AC_CMD_ARGS + 1, &r) == ACCT_LIMIT);
    REJECT(ACCT_UNSUPPORTED, S("other"));
    REJECT(ACCT_INVALID, S("userdel"), (ac_span){0});
    REJECT(ACCT_FORMAT, S("userdel"), S("a\0b"));
    REJECT(ACCT_FORMAT, S("userdel"));
    char name[AC_ID_NAME_MAX + 1];
    memset(name, 'x', sizeof(name));
    REJECT(ACCT_LIMIT, S("userdel"), ((ac_span){name, sizeof(name)}));
    REJECT(ACCT_LIMIT, S("userdel"), ((ac_span){name, SIZE_MAX}));
    /* Distinct two-digit names avoid delimiter bytes and fit in the bounded list. */
    char list[3 * (AC_MEMBERS + 1)];
    for (size_t i = 0; i <= AC_MEMBERS; ++i) {
        list[3 * i] = (char)('0' + i / 10);
        list[3 * i + 1] = (char)('0' + i % 10);
        list[3 * i + 2] = ',';
    }
    REJECT(ACCT_LIMIT, S("gpasswd"), S("-M"), ((ac_span){list, sizeof(list) - 1}), S("g"));
    /* The list fits one change even when it exceeds the edit batch limit. */
    ac_span full = {list, 3 * AC_MEMBERS - 1};
    WARD_CHECK(!PARSE(S("groupmod"), S("-a"), S("-U"), full, S("g")) && r.count == 1 &&
               r.changes[0].kind == AC_GROUP_APPEND_MEMBERS && same(r.changes[0].value, full));
    REJECT(ACCT_LIMIT, S("groupmod"), S("-a"), S("-U"), ((ac_span){list, sizeof(list) - 1}),
           S("g"));
    return 0;
}

static int extra_options(void)
{
    ac_cmd_request r;
    WARD_CHECK(!PARSE(S("useradd"), S("-u3"), S("-g4"), S("-Gstaff"), S("-d/home/u"),
                      S("--shell=/bin/sh"), S("u")));
    WARD_CHECK(r.count == 4 && r.changes[1].kind == AC_USER_GROUPS &&
               r.changes[2].kind == AC_USER_HOME && r.changes[3].kind == AC_USER_SHELL);
    WARD_CHECK(!PARSE(S("usermod"), S("-a"), S("-G"), S("g,h"), S("u")) &&
               r.changes[0].kind == AC_USER_APPEND_GROUPS);
    WARD_CHECK(!PARSE(S("usermod"), S("--remove"), S("--groups=h"), S("u")) &&
               r.changes[0].kind == AC_USER_REMOVE_GROUPS);
    WARD_CHECK(!PARSE(S("usermod"), S("-G"), S(""), S("u")) && r.changes[0].kind == AC_USER_GROUPS);
    WARD_CHECK(!PARSE(S("usermod"), S("--home=/home/u"), S("-s/bin/new"), S("u")));
    WARD_CHECK(!PARSE(S("pwck"), S("-q"), S("-r")) && r.quiet);
    WARD_CHECK(!PARSE(S("grpck"), S("-r"), S("--silence-warnings")) && r.quiet);
    REJECT(ACCT_FORMAT, S("usermod"), S("-a"), S("u"));
    REJECT(ACCT_FORMAT, S("usermod"), S("-r"), S("-G"), S(""), S("u"));
    REJECT(ACCT_FORMAT, S("usermod"), S("-a"), S("-r"), S("-G"), S("g"), S("u"));
    REJECT(ACCT_FORMAT, S("usermod"), S("-Gg,g"), S("u"));
    REJECT(ACCT_FORMAT, S("usermod"), S("-c"), S("bad\nline"), S("u"));
    REJECT(ACCT_FORMAT, S("useradd"), S("-u3"), S("-g4"), S("--home-dir=./d"), S("u"));
    ac_span paths[] = {S(""),      S("/"),    S("/h/"),  S("/./h"),  S("/h/.."),
                       S("/h//d"), S("/h:x"), S("/q\n"), S("/\x7f"), {0}};
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i)
        WARD_CHECK(!ac_account_path(paths[i]));
    WARD_CHECK(ac_account_path(S("/home/.local")));
    return 0;
}

static int projected_members(void)
{
    ac_cmd_request r;
    ac_cmd_binding b;
    ac_cmd_list list;
    const ac_span add[] = {S("groupadd"), S("-f"), S("-U"), S(",z,zz,z,Z,,zz,a,"), S("team")};
    WARD_CHECK(!ac_cmd_parse_dispatch(add, 5, &r, &b, &list, NULL));
    WARD_CHECK(list.count == 4 && same(list.items[0], S("z")) && same(list.items[1], S("zz")) &&
               same(list.items[2], S("Z")) && same(list.items[3], S("a")));
    WARD_CHECK(same(r.changes[1].value, add[3]) && b.group_force);
    const ac_span empty[] = {S("groupadd"), S("-f"), S("-U"), S(""), S("team")};
    WARD_CHECK(!ac_cmd_parse_dispatch(empty, 5, &r, &b, &list, NULL) && !list.count &&
               r.count == 2 && r.changes[1].kind == AC_GROUP_MEMBERS && !r.changes[1].value.size &&
               b.group_force);
    const ac_span duplicate[] = {S("groupmod"), S("-U"), S("a,a"), S("team")};
    WARD_CHECK(ac_cmd_parse(duplicate, 4, &r) == ACCT_FORMAT && !r.count);
    WARD_CHECK(ac_cmd_parse_bound(duplicate, 4, &r, &b) == ACCT_FORMAT && !r.count);
    const ac_span replace[] = {S("groupmod"), S("--users=c,b,c,a"), S("team")};
    WARD_CHECK(!ac_cmd_parse_dispatch(replace, 3, &r, NULL, &list, NULL) && list.count == 3 &&
               same(list.items[0], S("c")) && same(list.items[1], S("b")) &&
               same(list.items[2], S("a")));
    const ac_span bad[] = {S("groupmod"), S("-aU"), S("b,a,b"), S("-n42"), S("team")};
    WARD_CHECK(ac_cmd_parse_dispatch(bad, 5, &r, &b, &list, NULL) == ACCT_FORMAT && !r.count &&
               !list.count && !list.items[0].data);
    const ac_span strict[] = {S("groupadd"), S("-g20"), S("-Ua,a"), S("team")};
    WARD_CHECK(ac_cmd_parse_bound(strict, 4, &r, &b) == ACCT_FORMAT && !b.group_force);
    WARD_CHECK(!ac_cmd_parse_dispatch(strict, 4, &r, NULL, &list, NULL) && list.count == 1 &&
               same(list.items[0], S("a")));
    const ac_span system[] = {S("groupadd"), S("-r"), S("--users=c,b,c,a,"), S("team")};
    WARD_CHECK(!ac_cmd_parse_dispatch(system, 4, &r, &b, &list, NULL) && b.system && b.next &&
               !b.group_force && list.count == 3 && same(list.items[0], S("c")) &&
               same(list.items[1], S("b")) && same(list.items[2], S("a")));
    return 0;
}

int main(void)
{
    WARD_CHECK(!projected_members());
    WARD_CHECK(!append_members());
    WARD_CHECK(!force_group());
    WARD_CHECK(!unmapped());
    WARD_CHECK(!extra_options());
    WARD_CHECK(!users() && !groups() && !dates() && !checks() && !bounds());
    return 0;
}
