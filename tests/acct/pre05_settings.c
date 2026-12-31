/* The driver supplies the 60 documented but unsupported names. Parse only
 * synthetic in-memory inputs. No configuration file or command is opened. */
#include "defaults.h"
#include "ward_test.h"

#include <string.h>

typedef struct {
    const char *name, *sample;
    ac_def_key field;
    uint64_t expected;
} setting;

static const setting active[] = {
    {"UID_MIN", "10", AC_DEF_UID_MIN, 10},
    {"UID_MAX", "20", AC_DEF_UID_MAX, 20},
    {"GID_MIN", "11", AC_DEF_GID_MIN, 11},
    {"GID_MAX", "22", AC_DEF_GID_MAX, 22},
    {"SYS_UID_MIN", "1", AC_DEF_SYS_UID_MIN, 1},
    {"SYS_UID_MAX", "9", AC_DEF_SYS_UID_MAX, 9},
    {"SYS_GID_MIN", "1", AC_DEF_SYS_GID_MIN, 1},
    {"SYS_GID_MAX", "10", AC_DEF_SYS_GID_MAX, 10},
    {"PASS_MIN_DAYS", "3", AC_DEF_PASS_MIN, 3},
    {"PASS_MAX_DAYS", "75", AC_DEF_PASS_MAX, 75},
    {"PASS_WARN_AGE", "2", AC_DEF_PASS_WARN, 2},
    {"ENCRYPT_METHOD", "SHA512", AC_DEF_METHOD, AC_DEF_SHA512},
    {"SHA_CRYPT_MIN_ROUNDS", "1000", AC_DEF_SHA_MIN, 1000},
    {"SHA_CRYPT_MAX_ROUNDS", "999999999", AC_DEF_SHA_MAX, 999999999},
    {"UMASK", "0022", AC_DEF_UMASK, 022},
    {"HOME_MODE", "0700", AC_DEF_HOME_MODE, 0700},
    {"CREATE_HOME", "yes", AC_DEF_CREATE_HOME, 1},
    {"USERGROUPS_ENAB", "no", AC_DEF_USER_GROUPS, 0},
    {"MAX_MEMBERS_PER_GROUP", "5", AC_DEF_GROUP_MEMBERS, 5},
};

int main(int argc, char **argv)
{
    const size_t count = sizeof(active) / sizeof(active[0]);
    WARD_CHECK(count == 19 && argc == 61);
    char input[1024];
    size_t used = 0;
    for (size_t i = 0; i < count; ++i) {
        int n = snprintf(input + used, sizeof(input) - used, "%s %s\n", active[i].name,
                         active[i].sample);
        WARD_CHECK(n > 0 && (size_t)n < sizeof(input) - used);
        used += (size_t)n;
    }
    ac_defaults cfg;
    ac_def_issue issue;
    WARD_CHECK(ac_defaults_parse((ac_span){input, used}, 1, &cfg, &issue) == AC_DEF_OK &&
               cfg.source == 1 && !cfg.warnings);
    for (size_t i = 0; i < count; ++i) {
        ac_def_value v = cfg.values[active[i].field];
        WARD_CHECK(v.origin == AC_DEF_LOGIN && v.line == i + 1 && v.value == active[i].expected);
        printf("%s\tread\n", active[i].name);
    }
    for (int i = 1; i < argc; ++i) {
        int n = snprintf(input, sizeof(input), "UID_MIN 10\n%s 1\n", argv[i]);
        WARD_CHECK(n > 0 && (size_t)n < sizeof(input));
        WARD_CHECK(ac_defaults_parse((ac_span){input, (size_t)n}, 2, &cfg, &issue) ==
                   AC_DEF_UNSUPPORTED);
        WARD_CHECK(issue.line == 2 && issue.source == 2 && issue.key == AC_DEF_KEYS &&
                   cfg.source == 0 && !cfg.values[AC_DEF_UID_MIN].origin);
        printf("%s\tunsupported\n", argv[i]);
    }
    return 0;
}
