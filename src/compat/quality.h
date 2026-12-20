#ifndef WARD_QUALITY_H
#define WARD_QUALITY_H
#include "pwquality.h"
#include "engine.h"

enum { Q_KEYS = PWQ_SETTING_USER_SUBSTR + 1, Q_OPTION_MAX = 4096 };
typedef struct {
    size_t line, order;
    char name[WARD_NAME_CAP];
} q_origin_t;
struct pwquality_settings {
    int value[Q_KEYS];
    char *path, *words;
    size_t order;
    q_origin_t origin[Q_KEYS];
};
int q_rating(const char *value, size_t n, int minimum, unsigned classes);
int q_assign(pwquality_settings_t *s, const char *name, size_t n, const char *value,
             const char *file, size_t line);
int q_detail(void **result, int code, const char *text, unsigned bound);
#endif
