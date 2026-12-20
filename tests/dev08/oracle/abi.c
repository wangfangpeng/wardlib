/* Build and run with either public header pair. The link must resolve the
 * promised functions with precisely these types. No policy calls are made. */
#include <stddef.h>
#include <stdio.h>
#include <crack.h>
#include <pwquality.h>
typedef pwquality_settings_t settings_t;

static const char *(*volatile k01)(const char *, const char *) = FascistCheck;
static const char *(*volatile k02)(const char *, const char *, const char *,
                                   const char *) = FascistCheckUser;
static const char *(*volatile k03)(void) = GetDefaultCracklibDict;
static settings_t *(*volatile q01)(void) = pwquality_default_settings;
static void (*volatile q02)(settings_t *) = pwquality_free_settings;
static int (*volatile q03)(settings_t *, const char *, void **) = pwquality_read_config;
static int (*volatile q04)(settings_t *, const char *) = pwquality_set_option;
static int (*volatile q05)(settings_t *, int, int) = pwquality_set_int_value;
static int (*volatile q06)(settings_t *, int, int *) = pwquality_get_int_value;
static int (*volatile q07)(settings_t *, const char *, const char *, const char *,
                           void **) = pwquality_check;
static int (*volatile q08)(settings_t *, int, char **) = pwquality_generate;
static const char *(*volatile q09)(char *, size_t, int, void *) = pwquality_strerror;

int main(void)
{
    if (!k01 || !k02 || !k03 || !q01 || !q02 || !q03 || !q04 || !q05 || !q06 || !q07 || !q08 ||
        !q09)
        return 1;
#define REPORT(key)                                                                                \
    if (printf(#key "=%d\n", (int)(key)) < 0)                                                      \
    return 1
    REPORT(PWQ_SETTING_DIFF_OK);
    REPORT(PWQ_SETTING_MIN_LENGTH);
    REPORT(PWQ_SETTING_DIG_CREDIT);
    REPORT(PWQ_SETTING_UP_CREDIT);
    REPORT(PWQ_SETTING_LOW_CREDIT);
    REPORT(PWQ_SETTING_OTH_CREDIT);
    REPORT(PWQ_SETTING_MIN_CLASS);
    REPORT(PWQ_SETTING_MAX_REPEAT);
    REPORT(PWQ_SETTING_DICT_PATH);
    REPORT(PWQ_SETTING_MAX_CLASS_REPEAT);
    REPORT(PWQ_SETTING_GECOS_CHECK);
    REPORT(PWQ_SETTING_BAD_WORDS);
    REPORT(PWQ_SETTING_MAX_SEQUENCE);
    REPORT(PWQ_SETTING_DICT_CHECK);
    REPORT(PWQ_SETTING_USER_CHECK);
    REPORT(PWQ_SETTING_ENFORCING);
    REPORT(PWQ_SETTING_RETRY_TIMES);
    REPORT(PWQ_SETTING_ENFORCE_ROOT);
    REPORT(PWQ_SETTING_LOCAL_USERS);
    REPORT(PWQ_SETTING_USER_SUBSTR);
    REPORT(PWQ_MAX_ENTROPY_BITS);
    REPORT(PWQ_MIN_ENTROPY_BITS);
    REPORT(PWQ_MAX_ERROR_MESSAGE_LEN);
    REPORT(PWQ_ERROR_SUCCESS);
    REPORT(PWQ_ERROR_FATAL_FAILURE);
    REPORT(PWQ_ERROR_INTEGER);
    REPORT(PWQ_ERROR_CFGFILE_OPEN);
    REPORT(PWQ_ERROR_CFGFILE_MALFORMED);
    REPORT(PWQ_ERROR_UNKNOWN_SETTING);
    REPORT(PWQ_ERROR_NON_INT_SETTING);
    REPORT(PWQ_ERROR_NON_STR_SETTING);
    REPORT(PWQ_ERROR_MEM_ALLOC);
    REPORT(PWQ_ERROR_TOO_SIMILAR);
    REPORT(PWQ_ERROR_MIN_DIGITS);
    REPORT(PWQ_ERROR_MIN_UPPERS);
    REPORT(PWQ_ERROR_MIN_LOWERS);
    REPORT(PWQ_ERROR_MIN_OTHERS);
    REPORT(PWQ_ERROR_MIN_LENGTH);
    REPORT(PWQ_ERROR_PALINDROME);
    REPORT(PWQ_ERROR_CASE_CHANGES_ONLY);
    REPORT(PWQ_ERROR_ROTATED);
    REPORT(PWQ_ERROR_MIN_CLASSES);
    REPORT(PWQ_ERROR_MAX_CONSECUTIVE);
    REPORT(PWQ_ERROR_EMPTY_PASSWORD);
    REPORT(PWQ_ERROR_SAME_PASSWORD);
    REPORT(PWQ_ERROR_CRACKLIB_CHECK);
    REPORT(PWQ_ERROR_RNG);
    REPORT(PWQ_ERROR_GENERATION_FAILED);
    REPORT(PWQ_ERROR_USER_CHECK);
    REPORT(PWQ_ERROR_GECOS_CHECK);
    REPORT(PWQ_ERROR_MAX_CLASS_REPEAT);
    REPORT(PWQ_ERROR_BAD_WORDS);
    REPORT(PWQ_ERROR_MAX_SEQUENCE);
#undef REPORT
    return fflush(stdout) ? 1 : 0;
}
