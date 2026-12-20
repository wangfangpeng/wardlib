#include <crack.h>
#include "ward_test.h"
#include <string.h>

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
            WARD_CHECK(cases[i].answer ? answer && !strcmp(answer, cases[i].answer) : !answer);
        }
    }
    WARD_CHECK(!FascistCheckUser("a3@X!u7a", path, "hosttest", NULL));
    WARD_CHECK(FascistCheckUser("a3@X!u7a", path, NULL, NULL));
    WARD_CHECK(FascistCheckUser(NULL, path, "hosttest", NULL));
    WARD_CHECK(FascistCheckUser("\xff", path, "hosttest", NULL));
    WARD_CHECK(!strcmp(FascistCheckUser("a3@X!u7a", "", "user", NULL), "error loading dictionary"));
    WARD_CHECK(!strcmp(FascistCheckUser("a3@X!u7a", "missing.wdict", "user", NULL),
                       "error loading dictionary"));
    WARD_CHECK(!FascistCheckUser("a3@X!u7a", NULL, "user", NULL));
    WARD_CHECK(!strcmp(FascistCheck("x", path), "it is WAY too short"));
    return 0;
}
