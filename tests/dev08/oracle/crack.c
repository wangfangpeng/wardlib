/* Link once per static library. This executable supplies a synthetic account
 * database and must only be run with isolated test dictionaries. */
#include <crack.h>
#include <errno.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

enum { PRESENT, NO_RECORD, DENIED, NOT_PERMITTED, IO_ERROR, NO_ENTRY, RETRY, MODES };
static int mode, bad_lookup;
static unsigned calls;

int getpwuid_r(uid_t uid, struct passwd *pwd, char *buffer, size_t size, struct passwd **result)
{
    static const char user[] = "hosttest";
    static const char gecos[] = "customperson,Field";
    ++calls;
    *result = NULL;
    if (uid != getuid() || size < sizeof(user) + sizeof(gecos)) {
        bad_lookup = 1;
        return EINVAL;
    }
    switch (mode) {
    case NO_RECORD:
        return 0;
    case DENIED:
        return EACCES;
    case NOT_PERMITTED:
        return EPERM;
    case IO_ERROR:
        return EIO;
    case NO_ENTRY:
        return ENOENT;
    case RETRY:
        if (calls == 1)
            return ERANGE;
        break;
    }
    memcpy(buffer, user, sizeof(user));
    memcpy(buffer + sizeof(user), gecos, sizeof(gecos));
    *pwd = (struct passwd){.pw_uid = uid, .pw_name = buffer, .pw_gecos = buffer + sizeof(user)};
    *result = pwd;
    return 0;
}

/* Fail the probe instead of falling through to the host account database. */
struct passwd *getpwuid(uid_t uid)
{
    (void)uid;
    bad_lookup = 1;
    errno = EIO;
    return NULL;
}

static int report(int api, size_t path, size_t scenario, size_t input, const char *message)
{
    return printf("K%02d.%zu.%zu.%zu %u %s\n", api, path, scenario, input, calls,
                  message ? message : "OK") < 0;
}

int main(int argc, char **argv)
{
    const char *path = GetDefaultCracklibDict();
    if (argc != 3 || !path || !*path || strcmp(path, argv[1]) || !*argv[2])
        return 1;
    const char *paths[] = {NULL, path, argv[2], "offline-missing.wdict", ""};
    const char *inputs[] = {"a3@X!u7a", "hosttest", "customperson", "mapletree",
                            "x",        "aB2#",     "abababab",     "abcDefgh"};
    const struct {
        const char *user, *gecos;
    } contexts[] = {{"hosttest", NULL},
                    {"hosttest", ""},
                    {"hosttest", "customperson"},
                    {"hosttest", "customperson,Field"},
                    {"othername", "hosttest"},
                    {"othername", "customperson,Field"},
                    {"", NULL},
                    {"", ""},
                    {"", "customperson,Field"}};
    for (size_t p = 0; p < COUNT(paths); ++p) {
        for (mode = 0; mode < MODES; ++mode) {
            for (size_t i = 0; i < COUNT(inputs); ++i) {
                calls = 0;
                const char *message = FascistCheck(inputs[i], paths[p]);
                if (bad_lookup || report(1, p, (size_t)mode, i, message))
                    return 1;
                if (!p && !i && !calls)
                    return 1;
            }
        }
        for (size_t j = 0; j < COUNT(contexts); ++j) {
            for (size_t i = 0; i < COUNT(inputs); ++i) {
                calls = 0;
                const char *message =
                    FascistCheckUser(inputs[i], paths[p], contexts[j].user, contexts[j].gecos);
                if (bad_lookup || calls || report(2, p, j, i, message))
                    return 1;
            }
        }
        if (path != GetDefaultCracklibDict() || strcmp(path, argv[1]))
            return 1;
    }
    return fflush(stdout) != 0;
}
