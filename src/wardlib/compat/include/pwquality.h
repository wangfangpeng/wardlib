#ifndef WARD_PREVIEW_PWQUALITY_H
#define WARD_PREVIEW_PWQUALITY_H
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif

/* Source-compatibility identifiers for the 1.4.5 interface. */
#define PWQ_SETTING_DIFF_OK 1
#define PWQ_SETTING_MIN_LENGTH 3
#define PWQ_SETTING_DIG_CREDIT 4
#define PWQ_SETTING_UP_CREDIT 5
#define PWQ_SETTING_LOW_CREDIT 6
#define PWQ_SETTING_OTH_CREDIT 7
#define PWQ_SETTING_MIN_CLASS 8
#define PWQ_SETTING_MAX_REPEAT 9
#define PWQ_SETTING_DICT_PATH 10
#define PWQ_SETTING_MAX_CLASS_REPEAT 11
#define PWQ_SETTING_GECOS_CHECK 12
#define PWQ_SETTING_BAD_WORDS 13
#define PWQ_SETTING_MAX_SEQUENCE 14
#define PWQ_SETTING_DICT_CHECK 15
#define PWQ_SETTING_USER_CHECK 16
#define PWQ_SETTING_ENFORCING 17
#define PWQ_SETTING_RETRY_TIMES 18
#define PWQ_SETTING_ENFORCE_ROOT 19
#define PWQ_SETTING_LOCAL_USERS 20
#define PWQ_SETTING_USER_SUBSTR 21
#define PWQ_MAX_ENTROPY_BITS 256
#define PWQ_MIN_ENTROPY_BITS 56
#define PWQ_MAX_ERROR_MESSAGE_LEN 256
#define PWQ_ERROR_SUCCESS 0
#define PWQ_ERROR_FATAL_FAILURE -1
#define PWQ_ERROR_INTEGER -2
#define PWQ_ERROR_CFGFILE_OPEN -3
#define PWQ_ERROR_CFGFILE_MALFORMED -4
#define PWQ_ERROR_UNKNOWN_SETTING -5
#define PWQ_ERROR_NON_INT_SETTING -6
#define PWQ_ERROR_NON_STR_SETTING -7
#define PWQ_ERROR_MEM_ALLOC -8
#define PWQ_ERROR_TOO_SIMILAR -9
#define PWQ_ERROR_MIN_DIGITS -10
#define PWQ_ERROR_MIN_UPPERS -11
#define PWQ_ERROR_MIN_LOWERS -12
#define PWQ_ERROR_MIN_OTHERS -13
#define PWQ_ERROR_MIN_LENGTH -14
#define PWQ_ERROR_PALINDROME -15
#define PWQ_ERROR_CASE_CHANGES_ONLY -16
#define PWQ_ERROR_ROTATED -17
#define PWQ_ERROR_MIN_CLASSES -18
#define PWQ_ERROR_MAX_CONSECUTIVE -19
#define PWQ_ERROR_EMPTY_PASSWORD -20
#define PWQ_ERROR_SAME_PASSWORD -21
#define PWQ_ERROR_CRACKLIB_CHECK -22
#define PWQ_ERROR_RNG -23
#define PWQ_ERROR_GENERATION_FAILED -24
#define PWQ_ERROR_USER_CHECK -25
#define PWQ_ERROR_GECOS_CHECK -26
#define PWQ_ERROR_MAX_CLASS_REPEAT -27
#define PWQ_ERROR_BAD_WORDS -28
#define PWQ_ERROR_MAX_SEQUENCE -29

typedef struct pwquality_settings pwquality_settings_t;
#define WARD_Q_API __attribute__((visibility("default")))
/* Independent settings. Serialize updates and destruction with all users. */
WARD_Q_API pwquality_settings_t *pwquality_default_settings(void);
WARD_Q_API void pwquality_free_settings(pwquality_settings_t *settings);
WARD_Q_API int pwquality_read_config(pwquality_settings_t *settings, const char *file,
                                     void **detail);
WARD_Q_API int pwquality_set_option(pwquality_settings_t *settings, const char *option);
WARD_Q_API int pwquality_set_int_value(pwquality_settings_t *settings, int key, int number);
WARD_Q_API int pwquality_get_int_value(pwquality_settings_t *settings, int key, int *number);
/* A negative error or a 0..100 score. A score of zero is a success. */
WARD_Q_API int pwquality_check(pwquality_settings_t *settings, const char *value, const char *old,
                               const char *user, void **detail);
/* On success the caller wipes the result and frees it with free(). */
WARD_Q_API int pwquality_generate(pwquality_settings_t *settings, int bits, char **result);
/* Pass detail once with its matching status and then clear the caller's slot.
 * Use the returned pointer, which can refer to a literal. */
WARD_Q_API const char *pwquality_strerror(char *buffer, size_t capacity, int status, void *detail);
#undef WARD_Q_API
#ifdef __cplusplus
}
#endif
#endif
