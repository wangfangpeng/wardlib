#include <crack.h>
#include "ward_test.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int matches(const char *actual, const char *expected)
{
    return expected ? actual && !strcmp(actual, expected) : !actual;
}

static int replace_dictionary(const char *source)
{
    char folder[] = "copy-XXXXXX";
    WARD_CHECK(mkdtemp(folder) && !chdir(folder));
    const char *name = "copy.wdict";
    const char *error = "error loading dictionary";
    const char *hit = "it is based on a dictionary word";
    for (int pass = 0; pass < 3; pass++) {
        FILE *out = fopen("stage", "wb");
        WARD_CHECK(out);
        int ok = 1;
        if (pass == 1) {
            ok = fputc(0, out) != EOF;
        } else {
            FILE *in = fopen(source, "rb");
            if (in) {
                int c;
                while (ok && (c = fgetc(in)) != EOF)
                    ok = fputc(c, out) != EOF;
                if (ferror(in))
                    ok = 0;
                if (fclose(in))
                    ok = 0;
            } else {
                ok = 0;
            }
        }
        if (fclose(out))
            ok = 0;
        WARD_CHECK(ok && !chmod("stage", 0600) && !rename("stage", name));
        WARD_CHECK(
            matches(FascistCheckUser("mapletree", name, "other", NULL), pass == 1 ? error : hit));
        WARD_CHECK(
            matches(FascistCheckUser("a3@X!u7a", name, "other", NULL), pass == 1 ? error : NULL));
    }
    WARD_CHECK(!chmod(name, 0000));
    if (access(name, R_OK))
        WARD_CHECK(matches(FascistCheckUser("a3@X!u7a", name, "other", NULL), error));
    WARD_CHECK(!chmod(name, 0620));
    WARD_CHECK(matches(FascistCheckUser("a3@X!u7a", name, "other", NULL), error));
    WARD_CHECK(!unlink(name));
    WARD_CHECK(matches(FascistCheckUser("a3@X!u7a", name, "other", NULL), error));
    WARD_CHECK(!chdir("..") && !rmdir(folder));
    return 0;
}

struct scenario {
    const char *user, *gecos, *answer;
};

static void *exercise(void *arg)
{
    const struct scenario *s = arg;
    const char *path = GetDefaultCracklibDict();
    for (int i = 0; i < 32; i++) {
        const char *answer = FascistCheckUser("hosttest", i % 2 ? path : NULL, s->user, s->gecos);
        if (path != GetDefaultCracklibDict() || !matches(answer, s->answer))
            return arg;
    }
    return NULL;
}

static int concurrent(void)
{
    static struct scenario cases[] = {{"hosttest", NULL, "it is based on your username"},
                                      {"other", "hosttest", "it is based upon your password entry"},
                                      {"other", NULL, NULL}};
    pthread_t threads[6];
    for (size_t i = 0; i < 6; i++)
        WARD_CHECK(!pthread_create(&threads[i], NULL, exercise, &cases[i % 3]));
    for (size_t i = 0; i < 6; i++) {
        void *result;
        WARD_CHECK(!pthread_join(threads[i], &result) && !result);
    }
    return 0;
}

int main(void)
{
    const char *path = GetDefaultCracklibDict();
    WARD_CHECK(path && *path && path == GetDefaultCracklibDict());
    const struct {
        const char *data, *answer;
    } cases[] = {{"", "it is WAY too short"},
                 {"aB2#", "it is too short"},
                 {"abababab", "it does not contain enough DIFFERENT characters"},
                 {"abcDefgh", "it is too simplistic/systematic"},
                 {"mapletree", "it is based on a dictionary word"},
                 {"MAPLEtree", "it is based on a dictionary word"},
                 {"eertelpam", "it is based on a (reversed) dictionary word"},
                 {"hosttest", "it is based on your username"},
                 {"customperson", "it is based upon your password entry"},
                 {"a3@X!u7a", NULL},
                 {"qwerty", NULL},
                 {"17mapletree!", NULL}};
    const char *paths[] = {NULL, path, "/usr/share/cracklib/pw_dict"};
    for (size_t j = 0; j < sizeof(paths) / sizeof(*paths); j++) {
        for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
            const char *answer =
                FascistCheckUser(cases[i].data, paths[j], "hosttest", "customperson,Field");
            WARD_CHECK(matches(answer, cases[i].answer));
        }
    }
    WARD_CHECK(!FascistCheckUser("a3@X!u7a", path, "hosttest", NULL));
    WARD_CHECK(matches(FascistCheckUser("a3@X!u7a", path, NULL, NULL), "missing user context"));
    WARD_CHECK(!FascistCheckUser("hosttest", path, "", NULL));
    WARD_CHECK(matches(FascistCheckUser("customperson", path, "", "customperson,Field"),
                       "it is based upon your password entry"));
    WARD_CHECK(!FascistCheckUser("customperson", path, "hosttest", ""));
    WARD_CHECK(FascistCheckUser(NULL, path, "hosttest", NULL));
    WARD_CHECK(FascistCheckUser("\xff", path, "hosttest", NULL));
    const char *bad[] = {"", "missing.wdict", "old-prefix", "/usr/share/cracklib/pw_dict.other"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++)
        WARD_CHECK(matches(FascistCheckUser("a3@X!u7a", bad[i], "user", NULL),
                           "error loading dictionary"));
    WARD_CHECK(!FascistCheckUser("a3@X!u7a", NULL, "user", NULL));
    WARD_CHECK(matches(FascistCheck("x", path), "it is WAY too short"));
    WARD_CHECK(!replace_dictionary(path));
    WARD_CHECK(!concurrent());
    return 0;
}
