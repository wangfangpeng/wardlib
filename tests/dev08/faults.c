#include "crack.h"
#include "legacy.h"
#include "quality.h"
#include "ward_test.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int simulated_uid(uid_t uid, struct passwd *pwd, char *data, size_t n, struct passwd **out);
int simulated_name(const char *name, struct passwd *pwd, char *data, size_t n, struct passwd **out);
ward_err_t simulated_random(void *data, size_t n);
ward_err_t simulated_wipe(void *data, size_t n);
void *simulated_malloc(size_t n);
char *simulated_copy(const char *input);
ward_err_t simulated_find(const ward_dictionary_t *, ward_text_t, int, int, int *);

enum { NORMAL, OOM, PERM, IO, MISSING, BROKEN, ENTROPY, WIPE, DICTIONARY };
static int failure;

int simulated_uid(uid_t uid, struct passwd *pwd, char *data, size_t n, struct passwd **out)
{
    (void)uid;
    return simulated_name("account", pwd, data, n, out);
}
int simulated_name(const char *name, struct passwd *pwd, char *data, size_t n, struct passwd **out)
{
    (void)name;
    (void)data;
    (void)n;
    if (failure == PERM)
        return EPERM;
    if (failure == IO)
        return EIO;
    if (failure == MISSING)
        return 0;
    pwd->pw_name = failure == BROKEN ? NULL : "account";
    pwd->pw_gecos = "abc,Unit Person";
    *out = pwd;
    return 0;
}
ward_err_t simulated_random(void *data, size_t n)
{
    if (failure == ENTROPY)
        return WARD_ENTROPY;
    for (size_t i = 0; i < n; i++)
        ((unsigned char *)data)[i] = (unsigned char)(i * 11);
    return WARD_OK;
}
ward_err_t simulated_wipe(void *data, size_t n)
{
    return failure == WIPE ? WARD_INTERNAL : ward_memzero(data, n);
}
void *simulated_malloc(size_t n)
{
    return failure == OOM ? NULL : malloc(n);
}
char *simulated_copy(const char *input)
{
    return failure == OOM ? NULL : strdup(input);
}
ward_err_t simulated_find(const ward_dictionary_t *d, ward_text_t t, int folded, int prefix,
                          int *out)
{
    return failure == DICTIONARY ? WARD_IO : ward_dictionary_find(d, t, folded, prefix, out);
}

static int injected(pwquality_settings_t *s)
{
    char *out = (char *)s;
    void *aux = NULL;
    WARD_CHECK(!pwquality_set_option(s, "dictcheck=0"));
    failure = OOM;
    WARD_CHECK(pwquality_generate(s, 56, &out) == PWQ_ERROR_MEM_ALLOC && !out);
    WARD_CHECK(pwquality_set_option(s, "badwords=extra") == PWQ_ERROR_MEM_ALLOC);
    WARD_CHECK(pwquality_check(s, "abc", NULL, NULL, &aux) == PWQ_ERROR_MEM_ALLOC && !aux);
    WARD_CHECK(FascistCheck("A", NULL));
    failure = ENTROPY;
    WARD_CHECK(pwquality_generate(s, 56, &out) == PWQ_ERROR_RNG && !out);
    failure = WIPE;
    WARD_CHECK(pwquality_generate(s, 56, &out) == PWQ_ERROR_FATAL_FAILURE && !out);
    WARD_CHECK(FascistCheck("Z9pQ!rTw", NULL));
    failure = DICTIONARY;
    WARD_CHECK(FascistCheckUser("Z9pQ!rTw", NULL, "account", NULL));
    WARD_CHECK(!pwquality_set_option(s, "gecoscheck=1"));
    for (failure = PERM; failure <= BROKEN; failure++) {
        int r = pwquality_check(s, "Z9pQ!rTw", NULL, "account", NULL);
        WARD_CHECK(failure == MISSING ? r == 40 : r == PWQ_ERROR_FATAL_FAILURE);
        WARD_CHECK(!!FascistCheck("Z9pQ!rTw", NULL) == (failure != MISSING));
    }
    failure = MISSING;
    WARD_CHECK(!pwquality_set_option(s, "badwords=Unit"));
    WARD_CHECK(pwquality_check(s, "Z9pUnit!", NULL, "account", NULL) == PWQ_ERROR_BAD_WORDS);
    WARD_CHECK(!pwquality_set_option(s, "badwords="));
    WARD_CHECK(q_rating("a", 1, 5, 1) == PWQ_ERROR_FATAL_FAILURE);
    WARD_CHECK(q_rating(NULL, 1, 8, 1) == PWQ_ERROR_FATAL_FAILURE);
    WARD_CHECK(q_rating("", 0, 8, 0) == PWQ_ERROR_FATAL_FAILURE);
    WARD_CHECK(q_rating("a", 1, 8, 5) == PWQ_ERROR_FATAL_FAILURE);
    failure = NORMAL;
    WARD_CHECK(pwquality_check(s, "Z9pQabc!", NULL, "account", NULL) >= 0);
    WARD_CHECK(pwquality_check(s, "Z9pUnit!", NULL, "account", NULL) == PWQ_ERROR_GECOS_CHECK);
    WARD_CHECK(pwquality_check(s, "Z9pUnit!", NULL, "", NULL) >= 0);
    WARD_CHECK(!pwquality_set_option(s, "usersubstr=4"));
    WARD_CHECK(pwquality_check(s, "Z9pccou!", NULL, "account", NULL) == PWQ_ERROR_USER_CHECK);
    WARD_CHECK(!pwquality_set_option(s, "usercheck=0"));
    WARD_CHECK(pwquality_check(s, "Z9pccou!", NULL, "account", NULL) >= 0);
    WARD_CHECK(!pwquality_set_option(s, "badwords=abcd GHIJ"));
    WARD_CHECK(pwquality_check(s, "Z9pQ!rTw", "p", "account", NULL) == 40);
    return 0;
}

int main(void)
{
    pwquality_settings_t *s = pwquality_default_settings();
    WARD_CHECK(s && !injected(s));
    char long_text[WARD_INPUT_MAX + 2];
    memset(long_text, 'z', sizeof(long_text));
    long_text[sizeof(long_text) - 1] = 0;
    WARD_CHECK(pwquality_check(s, long_text, NULL, NULL, NULL) == PWQ_ERROR_FATAL_FAILURE);
    WARD_CHECK(pwquality_check(s, "short", long_text, NULL, NULL) == PWQ_ERROR_FATAL_FAILURE);
    WARD_CHECK(pwquality_check(s, "short", NULL, long_text, NULL) == PWQ_ERROR_FATAL_FAILURE);
    WARD_CHECK(pwquality_set_option(s, long_text) == PWQ_ERROR_CFGFILE_MALFORMED);
    WARD_CHECK(FascistCheckUser("Z9pQ!rTw", long_text, "account", NULL));
    WARD_CHECK(FascistCheckUser("Z9pQ!rTw", NULL, long_text, NULL));
    WARD_CHECK(FascistCheckUser("Z9pQ!rTw", NULL, "account", long_text));
    WARD_CHECK(!FascistCheckUser("中甲A9!LZz", NULL, "x", NULL));
    WARD_CHECK(!FascistCheckUser("Z9pQ$rTw", NULL, "account", NULL));
    WARD_CHECK(pwquality_read_config(NULL, NULL, NULL) == PWQ_ERROR_FATAL_FAILURE);
    WARD_CHECK(pwquality_check(NULL, "x", NULL, NULL, NULL) == PWQ_ERROR_FATAL_FAILURE);
    WARD_CHECK(pwquality_set_int_value(NULL, 3, 6) == PWQ_ERROR_FATAL_FAILURE);
    WARD_CHECK(pwquality_get_int_value(s, 3, NULL) == PWQ_ERROR_FATAL_FAILURE);
    WARD_CHECK(pwquality_set_option(s, NULL) == PWQ_ERROR_FATAL_FAILURE);
    WARD_CHECK(pwquality_read_config(s, "", NULL) == PWQ_ERROR_CFGFILE_OPEN);
    WARD_CHECK(!pwquality_read_config(s, NULL, NULL));
    WARD_CHECK(!mkdir("empty", 0700));
    WARD_CHECK(!pwquality_read_config(s, NULL, NULL));
    WARD_CHECK(!rmdir("empty"));
    char *out = (char *)s;
    WARD_CHECK(pwquality_generate(NULL, 56, &out) == PWQ_ERROR_FATAL_FAILURE && !out);
    pwquality_free_settings(s);
    pwquality_free_settings(NULL);
    return 0;
}
