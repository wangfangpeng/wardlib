#include "legacy.h"
#include "quality.h"
#include <stdlib.h>
#include <string.h>

static int folded(char c)
{
    return (int)ward_fold((unsigned char)c);
}

static int match(ward_text_t text, ward_text_t term)
{
    if (term.length <= 3 || term.length > text.length)
        return 0;
    for (size_t i = 0; i <= text.length - term.length; i++) {
        int same = 1, reverse = 1;
        for (size_t j = 0; j < term.length && (same || reverse); j++) {
            int c = folded(text.data[i + j]);
            same &= c == folded(term.data[j]);
            reverse &= c == folded(term.data[term.length - 1 - j]);
        }
        if (same || reverse)
            return 1;
    }
    return 0;
}

static int words(ward_text_t text, const char *str, int profile)
{
    if (!str)
        return 0;
    const char *start = str;
    for (const char *p = str;; p++) {
        if (*p && *p != ' ' && *p != '\t' && (!profile || *p != ','))
            continue;
        if (match(text, (ward_text_t){start, (size_t)(p - start)}))
            return 1;
        if (!*p)
            break;
        start = p + 1;
    }
    return 0;
}

static int context(const pwquality_settings_t *s, ward_text_t text, const char *user)
{
    if (user && *user) {
        size_t len = strlen(user);
        if (s->value[PWQ_SETTING_USER_CHECK]) {
            int setting = s->value[PWQ_SETTING_USER_SUBSTR];
            size_t n = setting > 3 && (size_t)setting < len ? (size_t)setting : len;
            for (size_t i = 0; i <= len - n; i++)
                if (match(text, (ward_text_t){user + i, n}))
                    return PWQ_ERROR_USER_CHECK;
        }
        if (s->value[PWQ_SETTING_GECOS_CHECK]) {
            compat_user_t info = {0};
            ward_err_t e = compat_lookup(user, &info);
            if (e && e != WARD_NOENT)
                return PWQ_ERROR_FATAL_FAILURE;
            if (e == WARD_OK) {
                int reject = words(text, info.record.pw_gecos, 1);
                compat_release(&info);
                if (reject)
                    return PWQ_ERROR_GECOS_CHECK;
            }
        }
    }
    return words(text, s->words, 0) ? PWQ_ERROR_BAD_WORDS : 0;
}

static int previous(ward_text_t text, const char *old, int distance)
{
    if (!old || !*old)
        return 0;
    size_t n = strlen(old);
    if (n == text.length && !memcmp(text.data, old, n))
        return PWQ_ERROR_SAME_PASSWORD;
    if (distance <= 0)
        return 0;
    if (n == text.length) {
        if (!ward_word_compare(text, (ward_text_t){old, n}, 1))
            return PWQ_ERROR_CASE_CHANGES_ONLY;
        for (size_t i = 1; i < n; i++)
            if (!memcmp(text.data, old + i, n - i) && !memcmp(text.data + n - i, old, i))
                return PWQ_ERROR_ROTATED;
    }
    /* One dynamic-programming row, bounded by the validated byte limit. */
    size_t delta = text.length > n ? text.length - n : n - text.length;
    if (delta >= (size_t)distance || text.length >= n * 2)
        return 0;
    uint16_t row[WARD_INPUT_MAX + 1];
    for (size_t j = 0; j <= n; j++)
        row[j] = (uint16_t)j;
    for (size_t i = 1; i <= text.length; i++) {
        int diagonal = row[0];
        row[0] = (uint16_t)i;
        for (size_t j = 1; j <= n; j++) {
            int change = diagonal + (folded(text.data[i - 1]) != folded(old[j - 1]));
            diagonal = row[j];
            int step = 1 + (row[j] < row[j - 1] ? row[j] : row[j - 1]);
            row[j] = (uint16_t)(change < step ? change : step);
        }
    }
    int answer = row[n] < distance ? PWQ_ERROR_TOO_SIMILAR : 0;
    return ward_memzero(row, sizeof(row)) ? PWQ_ERROR_FATAL_FAILURE : answer;
}

static int structure(const int *v, ward_text_t text, void **detail, unsigned *types)
{
    int count[4] = {0};
    int classes = 0, last = -1, repeat = 0, run = 0, direction = 0, sequence = 0;
    int too_many = 0, monotonic = 0, palindrome = 1;
    for (size_t i = 0; i < text.length; i++) {
        unsigned k = ward_class((unsigned char)text.data[i]);
        if (!count[k]++)
            classes++;
        run = i && k == ward_class((unsigned char)text.data[i - 1]) ? run + 1 : 1;
        if (v[PWQ_SETTING_MAX_CLASS_REPEAT] > 0 && run > v[PWQ_SETTING_MAX_CLASS_REPEAT])
            return q_detail(detail, PWQ_ERROR_MAX_CLASS_REPEAT, NULL,
                            (unsigned)v[PWQ_SETTING_MAX_CLASS_REPEAT]);
        int c = (unsigned char)text.data[i];
        repeat = c == last ? repeat + 1 : 1;
        if (v[PWQ_SETTING_MAX_REPEAT] > 0 && repeat > v[PWQ_SETTING_MAX_REPEAT])
            too_many = 1;
        int step = c - last;
        sequence = step != 1 && step != -1 ? 1 : step == direction ? sequence + 1 : 2;
        direction = step;
        if (v[PWQ_SETTING_MAX_SEQUENCE] > 0 && sequence > v[PWQ_SETTING_MAX_SEQUENCE])
            monotonic = 1;
        last = c;
        palindrome &= folded(text.data[i]) == folded(text.data[text.length - 1 - i]);
    }
    int credited = (int)text.length;
    for (int i = 0; i < 4; i++) {
        int credit = v[PWQ_SETTING_DIG_CREDIT + i];
        if (credit < -count[i])
            return q_detail(detail, PWQ_ERROR_MIN_DIGITS - i, NULL, 0u - (unsigned)credit);
        if (credit > 0)
            credited += count[i] < credit ? count[i] : credit;
    }
    if (credited < v[PWQ_SETTING_MIN_LENGTH])
        return q_detail(detail, PWQ_ERROR_MIN_LENGTH, NULL, (unsigned)v[PWQ_SETTING_MIN_LENGTH]);
    if (classes < v[PWQ_SETTING_MIN_CLASS])
        return q_detail(detail, PWQ_ERROR_MIN_CLASSES, NULL, (unsigned)v[PWQ_SETTING_MIN_CLASS]);
    if (palindrome)
        return PWQ_ERROR_PALINDROME;
    if (too_many)
        return q_detail(detail, PWQ_ERROR_MAX_CONSECUTIVE, NULL,
                        (unsigned)v[PWQ_SETTING_MAX_REPEAT]);
    if (monotonic)
        return q_detail(detail, PWQ_ERROR_MAX_SEQUENCE, NULL,
                        (unsigned)v[PWQ_SETTING_MAX_SEQUENCE]);
    *types = (unsigned)classes;
    return 0;
}

int pwquality_check(pwquality_settings_t *s, const char *value, const char *old, const char *user,
                    void **detail)
{
    if (detail)
        *detail = NULL;
    if (!s)
        return PWQ_ERROR_FATAL_FAILURE;
    if (!value || !*value)
        return PWQ_ERROR_EMPTY_PASSWORD;
    ward_text_t text = {value, strnlen(value, WARD_INPUT_MAX + 1)};
    size_t points;
    if (ward_text_validate(text, WARD_INPUT_MAX, &points) ||
        (old && strnlen(old, WARD_INPUT_MAX + 1) > WARD_INPUT_MAX) ||
        (user && strnlen(user, WARD_INPUT_MAX + 1) > WARD_INPUT_MAX))
        return PWQ_ERROR_FATAL_FAILURE;
    unsigned classes = 0;
    int result = previous(text, old, s->value[PWQ_SETTING_DIFF_OK]);
    if (!result)
        result = structure(s->value, text, detail, &classes);
    if (!result)
        result = context(s, text, user);
    if (result)
        return result;
    if (s->value[PWQ_SETTING_DICT_CHECK]) {
        const char *message = compat_assess(value, s->path, NULL, NULL);
        if (message)
            return q_detail(detail, PWQ_ERROR_CRACKLIB_CHECK, message, 0);
    }
    return q_rating(value, text.length, s->value[PWQ_SETTING_MIN_LENGTH], classes);
}
