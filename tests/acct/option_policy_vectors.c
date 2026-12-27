#include "option_policy.h"
#include "option_probes.h"

/* The expected decisions below are independent of the rule table. Keep
 * using the observed argv, including failures and options with a second
 * meaning on another tool. The policy has no account or filesystem input. */
typedef struct {
    const char *id;
    ac_option_reason reason;
    size_t primary;
} expectation;

static const expectation expected[] = {
    {"useradd.01", AC_OPTION_BADNAME, 1},       {"usermod.02", AC_OPTION_BADNAME, 1},
    {"pwck.01", AC_OPTION_BADNAME, 1},          {"useradd.18", AC_OPTION_NON_UNIQUE, 6},
    {"usermod.12", AC_OPTION_NON_UNIQUE, 1},    {"groupadd.05", AC_OPTION_NON_UNIQUE, 1},
    {"groupmod.05", AC_OPTION_NON_UNIQUE, 1},   {"userdel.01", AC_OPTION_FORCE_DELETE, 1},
    {"groupdel.01", AC_OPTION_FORCE_DELETE, 1}, {"chpasswd.04", AC_OPTION_MD5, 1},
    {"useradd.08", AC_OPTION_SUBIDS, 2},        {"usermod.20", AC_OPTION_SUBIDS, 1},
    {"usermod.21", AC_OPTION_SUBIDS, 1},        {"usermod.22", AC_OPTION_SUBIDS, 1},
    {"usermod.23", AC_OPTION_SUBIDS, 1},        {"useradd.26", AC_OPTION_SELINUX, 1},
    {"useradd.27", AC_OPTION_SELINUX, 1},       {"userdel.06", AC_OPTION_SELINUX, 1},
    {"usermod.24", AC_OPTION_SELINUX, 1},       {"usermod.25", AC_OPTION_SELINUX, 1}};
enum { COUNT = sizeof(expected) / sizeof(expected[0]) };
_Static_assert(COUNT == 20, "review HOST policy");

static int measure(const option_probe *p, unsigned char seen[COUNT])
{
    ac_span argv[AC_CMD_ARGS];
    const size_t count = probe_arguments(p, argv);
    WARD_CHECK(count > 1);
    ac_option_result result = {.id = "stale", .index = 99, .exit_code = 99};
    acct_rc rc = ac_option_policy(argv, count, &result);
    WARD_CHECK(rc != ACCT_OK);
    size_t k = 0;
    while (k < COUNT && strcmp(expected[k].id, p->id))
        ++k;
    if (k == COUNT) {
        WARD_CHECK(!result.id && !result.index && !result.exit_code &&
                   result.kind == AC_OPTION_NONE && result.reason == AC_OPTION_NO_REASON);
        int missing = !strcmp(p->probe, "alternate") &&
                      (!strcmp(p->id, "useradd.19") || !strcmp(p->id, "usermod.13") ||
                       !strcmp(p->id, "groupadd.06") || !strcmp(p->id, "groupmod.06"));
        WARD_CHECK(rc == (missing ? ACCT_FORMAT : ACCT_NOT_FOUND));
        return 0;
    }
    int alt = !strcmp(p->probe, "alternate");
    WARD_CHECK(alt || !strcmp(p->probe, "primary"));
    unsigned char mask = (unsigned char)(alt ? 2 : 1);
    WARD_CHECK(!(seen[k] & mask));
    seen[k] |= mask;
    const expectation *e = &expected[k];
    int labels = e->reason == AC_OPTION_SELINUX;
    int cut = labels || e->reason == AC_OPTION_SUBIDS;
    int missing = alt && labels && strcmp(e->id, "userdel.06");
    WARD_CHECK(!strcmp(p->input, "empty") && !strcmp(p->target, "-") && !strcmp(p->home, "-"));
    if (alt || labels) {
        WARD_CHECK(p->code > 0 && p->error && !strcmp(p->outer, "-"));
        if (labels)
            WARD_CHECK(p->code == 2);
    } else {
        WARD_CHECK(p->code == 0);
        if (e->reason == AC_OPTION_SUBIDS)
            WARD_CHECK(strstr(p->outer, "subuid") || strstr(p->outer, "subgid"));
    }
    WARD_CHECK(result.id && !strcmp(result.id, p->id) && result.index == (alt ? 1u : e->primary));
    WARD_CHECK(result.kind == (cut ? AC_OPTION_DISABLED : AC_OPTION_REFUSED));
    WARD_CHECK(result.reason == e->reason && result.exit_code == 2 && result.malformed == missing);
    WARD_CHECK(rc == (missing ? ACCT_FORMAT : cut ? ACCT_UNSUPPORTED : ACCT_DENIED));
    return 0;
}

int main(void)
{
    unsigned char seen[COUNT] = {0};
    for (size_t i = 0; i < PROBE_COUNT; i++)
        WARD_CHECK(!measure(&probes[i], seen));
    for (size_t k = 0; k < COUNT; k++)
        WARD_CHECK(seen[k] == 3);
    return 0;
}
