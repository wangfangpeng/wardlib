#include <pwquality.h>
#include "ward_test.h"
#include <limits.h>
#include <stdlib.h>
#include <string.h>

static int errors(void)
{
    static const struct {
        const char *option, *value, *old, *user;
        int status;
    } cases[] = {{NULL, "", NULL, NULL, -20},
                 {NULL, "aaaa", NULL, NULL, -14},
                 {"dcredit=-2", "aqwBt9zx", NULL, NULL, -10},
                 {"lcredit=-4", "a2K3xJv4", NULL, NULL, -12},
                 {"ucredit=-1", "a1c2x3qp", NULL, NULL, -11},
                 {"ocredit=-3", "aBQ9Yc9#", NULL, NULL, -13},
                 {"minclass=4", "aqwBt9zx", NULL, NULL, -18},
                 {"maxclassrepeat=2", "aaaxBt9zx", NULL, NULL, -27},
                 {"maxsequence=3", "abcdZt93", NULL, NULL, -29},
                 {"maxrepeat=2", "aaaB2zXp", NULL, NULL, -19},
                 {"maxrepeat=2", "aaaaaaaa", NULL, NULL, -15},
                 {"badwords=xyz other", "ABother2", NULL, NULL, -28},
                 {"minlen=10", "a2K3xJv4", NULL, NULL, -14},
                 {NULL, "a2K3xJv4", "a2K3xJv4", NULL, -21},
                 {"difok=0", "short", "short", NULL, -21},
                 {NULL, "Z9pQ!rTw", "z9Pq!Rtw", NULL, -16},
                 {NULL, "Z9pQ!rTw", "pQ!rTwZ9", NULL, -17},
                 {"difok=3", "Z9pQ!rTw", "Z9pQ!rTx", NULL, -9},
                 {NULL, "myuser1!", NULL, "user", -25},
                 {"dcredit=-2147483646", "aB3xy4!T", NULL, NULL, -10}};
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
        pwquality_settings_t *s = pwquality_default_settings();
        WARD_CHECK(s && !pwquality_set_option(s, "dictcheck=0"));
        if (cases[i].option)
            WARD_CHECK(!pwquality_set_option(s, cases[i].option));
        void *aux = NULL;
        int code = pwquality_check(s, cases[i].value, cases[i].old, cases[i].user, &aux);
        WARD_CHECK(code == cases[i].status);
        char buf[256];
        const char *text = pwquality_strerror(buf, sizeof(buf), code, aux);
        aux = NULL;
        WARD_CHECK(text && *text);
        if (code == -27)
            WARD_CHECK(!strcmp(
                text,
                "The password contains more than 2 characters of the same class consecutively"));
        pwquality_free_settings(s);
    }
    return 0;
}

static int generated(pwquality_settings_t *s)
{
    const int bits[] = {55, 56, 256, 257};
    for (size_t i = 0; i < 4; i++) {
        char *buf = NULL;
        WARD_CHECK(!pwquality_generate(s, bits[i], &buf) && buf);
        int score = pwquality_check(s, buf, NULL, NULL, NULL);
        WARD_CHECK(score >= 0 && score <= 100);
        size_t n = strlen(buf);
        volatile char *p = buf;
        for (size_t j = 0; j < n; j++)
            p[j] = 0;
        free(buf);
    }
    WARD_CHECK(!pwquality_set_option(s, "minlen=128"));
    char *out = (char *)s;
    WARD_CHECK(pwquality_generate(s, 257, &out) == PWQ_ERROR_GENERATION_FAILED && !out);
    WARD_CHECK(pwquality_generate(s, 56, NULL) == PWQ_ERROR_FATAL_FAILURE);
    return 0;
}

int main(void)
{
    WARD_CHECK(!errors());
    pwquality_settings_t *s = pwquality_default_settings();
    WARD_CHECK(s);
    void *aux = NULL;
    int r = pwquality_check(s, "mapletree", NULL, "hosttest", &aux);
    WARD_CHECK(r == PWQ_ERROR_CRACKLIB_CHECK && aux);
    char msg[256];
    WARD_CHECK(
        !strcmp(pwquality_strerror(msg, sizeof(msg), r, aux),
                "The password fails the dictionary check - it is based on a dictionary word"));
    aux = NULL;
    WARD_CHECK(!pwquality_set_option(s, "dictpath=missing.wdict"));
    WARD_CHECK(pwquality_check(s, "Z9pQ!rTw", NULL, NULL, NULL) == PWQ_ERROR_CRACKLIB_CHECK);
    char *missing = NULL;
    WARD_CHECK(pwquality_generate(s, 56, &missing) == PWQ_ERROR_GENERATION_FAILED && !missing);
    WARD_CHECK(!pwquality_set_option(s, "dictcheck=0"));
    int score = pwquality_check(s, "Z9pQ!rTw", NULL, NULL, &aux);
    WARD_CHECK(score == 40 && !aux);
    const struct {
        const char *sample;
        int expected;
    } scores[] = {{"aB3xGr7pax", 53}, {"aB3xGr7paxB", 65}, {"Z9pQ!rTw", 40}, {"abcdefgh", 0},
                  {"Aa1!Bb2?", 31},   {"中甲A9!LZz", 100}, {"a3@X!u7a", 37}};
    for (size_t i = 0; i < sizeof(scores) / sizeof(*scores); i++)
        WARD_CHECK(pwquality_check(s, scores[i].sample, NULL, NULL, NULL) == scores[i].expected);
    WARD_CHECK(!pwquality_set_option(s, "minlen=7") &&
               pwquality_check(s, "aB3xGr7pax", NULL, NULL, NULL) == 70);
    WARD_CHECK(!pwquality_set_option(s, "minlen=6") &&
               pwquality_check(s, "Z9pQ!rTw", NULL, NULL, NULL) == 76);
    WARD_CHECK(!pwquality_set_option(s, "minlen=8"));
    WARD_CHECK(pwquality_check(s, "Z9pQ!rTw", NULL, NULL, NULL) == score);
    WARD_CHECK(!pwquality_set_option(s, "difok=0"));
    WARD_CHECK(pwquality_check(s, "Z9pQ!rTw", "z9Pq!Rtw", NULL, NULL) == score);
    WARD_CHECK(!pwquality_set_option(s, "dcredit=1"));
    WARD_CHECK(pwquality_check(s, "a3@X!u7", NULL, "ab", NULL) >= 0);
    WARD_CHECK(!pwquality_set_option(s, "maxclassrepeat=2") &&
               !pwquality_set_option(s, "minlen=10"));
    WARD_CHECK(pwquality_check(s, "aaaa", NULL, NULL, NULL) == PWQ_ERROR_MAX_CLASS_REPEAT);
    WARD_CHECK(!pwquality_set_int_value(s, PWQ_SETTING_DIG_CREDIT, INT_MIN));
    WARD_CHECK(pwquality_check(s, "Z9pQ!rTw", NULL, NULL, NULL) == PWQ_ERROR_MIN_DIGITS);
    pwquality_free_settings(s);
    s = pwquality_default_settings();
    WARD_CHECK(s && !generated(s));
    pwquality_free_settings(s);
    return 0;
}
