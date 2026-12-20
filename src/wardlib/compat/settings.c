#include "quality.h"
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

static const char *const names[Q_KEYS] = {NULL,
                                          "difok",
                                          NULL,
                                          "minlen",
                                          "dcredit",
                                          "ucredit",
                                          "lcredit",
                                          "ocredit",
                                          "minclass",
                                          "maxrepeat",
                                          "dictpath",
                                          "maxclassrepeat",
                                          "gecoscheck",
                                          "badwords",
                                          "maxsequence",
                                          "dictcheck",
                                          "usercheck",
                                          "enforcing",
                                          "retry",
                                          "enforce_for_root",
                                          "local_users_only",
                                          "usersubstr"};

pwquality_settings_t *pwquality_default_settings(void)
{
    pwquality_settings_t *s = calloc(1, sizeof(*s));
    if (s) {
        s->value[PWQ_SETTING_DIFF_OK] = 1;
        s->value[PWQ_SETTING_MIN_LENGTH] = 8;
        s->value[PWQ_SETTING_DICT_CHECK] = 1;
        s->value[PWQ_SETTING_USER_CHECK] = 1;
        s->value[PWQ_SETTING_ENFORCING] = 1;
        s->value[PWQ_SETTING_RETRY_TIMES] = 1;
    }
    return s;
}

void pwquality_free_settings(pwquality_settings_t *s)
{
    if (s) {
        free(s->path);
        free(s->words);
        free(s);
    }
}

static int integer_key(int key)
{
    return key > 0 && key < Q_KEYS && names[key] && key != PWQ_SETTING_DICT_PATH &&
           key != PWQ_SETTING_BAD_WORDS;
}

int pwquality_get_int_value(pwquality_settings_t *s, int key, int *number)
{
    if (!s || !number)
        return PWQ_ERROR_FATAL_FAILURE;
    if (!integer_key(key))
        return PWQ_ERROR_NON_INT_SETTING;
    *number = s->value[key];
    return 0;
}

static void record(pwquality_settings_t *s, int key, const char *file, size_t line)
{
    q_origin_t *where = &s->origin[key];
    where->order = ++s->order;
    where->line = line;
    if (file)
        memcpy(where->name, file, strlen(file) + 1);
    else
        where->name[0] = 0;
}

static void number_set(pwquality_settings_t *s, int key, int value)
{
    if (key == PWQ_SETTING_MIN_LENGTH && value < 6)
        value = 6;
    if (key == PWQ_SETTING_MIN_CLASS && value > 4)
        value = 4;
    s->value[key] = value;
}

int pwquality_set_int_value(pwquality_settings_t *s, int key, int value)
{
    if (!s || s->order == SIZE_MAX)
        return PWQ_ERROR_FATAL_FAILURE;
    if (!integer_key(key))
        return PWQ_ERROR_NON_INT_SETTING;
    number_set(s, key, value);
    record(s, key, NULL, 0);
    return 0;
}

static int lookup(const char *name, size_t n)
{
    for (int key = 1; key < Q_KEYS; key++) {
        if (!names[key] || strlen(names[key]) != n)
            continue;
        size_t i = 0;
        while (i < n) {
            int c = name[i];
            if (c >= 'A' && c <= 'Z')
                c += 'a' - 'A';
            if (c != names[key][i])
                break;
            i++;
        }
        if (i == n)
            return key;
    }
    return 0;
}

int q_assign(pwquality_settings_t *s, const char *name, size_t n, const char *value,
             const char *file, size_t line)
{
    int key = lookup(name, n);
    if (!key)
        return PWQ_ERROR_UNKNOWN_SETTING;
    if (s->order == SIZE_MAX || (file && strlen(file) >= WARD_NAME_CAP))
        return PWQ_ERROR_FATAL_FAILURE;
    if (key == PWQ_SETTING_DICT_PATH || key == PWQ_SETTING_BAD_WORDS) {
        char **slot = key == PWQ_SETTING_DICT_PATH ? &s->path : &s->words;
        char *copy = strdup(value);
        if (!copy)
            return PWQ_ERROR_MEM_ALLOC;
        free(*slot);
        *slot = copy;
    } else if (key == PWQ_SETTING_ENFORCE_ROOT || key == PWQ_SETTING_LOCAL_USERS) {
        number_set(s, key, 1);
    } else {
        char *end;
        errno = 0;
        long x = strtol(value, &end, 10);
        if (end == value || *end || errno || x <= INT_MIN || x >= INT_MAX)
            return PWQ_ERROR_INTEGER;
        number_set(s, key, (int)x);
    }
    record(s, key, file, line);
    return 0;
}

int pwquality_set_option(pwquality_settings_t *s, const char *option)
{
    if (!s || !option)
        return PWQ_ERROR_FATAL_FAILURE;
    size_t len = strnlen(option, Q_OPTION_MAX + 1);
    if (len > Q_OPTION_MAX)
        return PWQ_ERROR_CFGFILE_MALFORMED;
    const char *eq = strchr(option, '=');
    return q_assign(s, option, eq ? (size_t)(eq - option) : len, eq ? eq + 1 : "", NULL, 0);
}
