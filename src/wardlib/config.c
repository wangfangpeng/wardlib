#include "engine.h"
#include <stdlib.h>
#include <string.h>

enum { MAX_FRAGMENTS = 128, MAX_CONFIG_BYTES = 1048576, MAX_LINE = 4096 };
static int space(char c)
{
    return c == ' ' || c == '\t';
}

static ward_err_t assign(ward_config_t *cfg, char *line, ward_origin_t *where)
{
    char *comment = strchr(line, '#');
    if (comment)
        *comment = 0;
    while (space(*line))
        line++;
    if (!*line)
        return WARD_OK;
    char *key = line;
    while (*line && !space(*line) && *line != '=')
        line++;
    if (!*line)
        return WARD_CONFIG;
    char *end = line;
    while (space(*line))
        line++;
    if (*line != '=')
        return WARD_CONFIG;
    line++;
    *end = 0;
    while (space(*line))
        line++;
    int negative = *line == '-';
    if (negative)
        line++;
    if (*line < '0' || *line > '9')
        return WARD_CONFIG;
    int value = 0;
    while (*line >= '0' && *line <= '9') {
        value = value * 10 + (*line++ - '0');
        if (value > WARD_INPUT_MAX)
            return WARD_CONFIG;
    }
    if (negative)
        value = -value;
    while (space(*line))
        line++;
    if (*line)
        return WARD_CONFIG;
    where->order++;
#define SETTING(field, lo, hi, init)                                                               \
    if (strcmp(key, #field) == 0) {                                                                \
        if (value < (lo) || value > (hi))                                                          \
            return WARD_CONFIG;                                                                    \
        cfg->policy.field = value;                                                                 \
        cfg->origin[WARD_KEY_##field] = *where;                                                    \
        return WARD_OK;                                                                            \
    }
#include "settings.def"
#undef SETTING
    return WARD_CONFIG;
}

static ward_err_t read_part(ward_config_t *cfg, ward_dir_t dir, ward_leaf_t file,
                            ward_origin_t *where, size_t *remaining)
{
    size_t written;
    ward_err_t e =
        ward_str_copy(where->leaf, sizeof(where->leaf), file.data, file.length, &written);
    if (e != WARD_OK)
        return e;
    ward_blob_t blob;
    e = ward_fs_read_file(dir, file, *remaining, &blob);
    if (e != WARD_OK)
        return e;
    *remaining -= blob.length;
    char *s = blob.block.data;
    if (memchr(s, 0, blob.length))
        e = WARD_EMBEDDED_NUL;
    where->line = 0;
    for (size_t pos = 0; e == WARD_OK && pos < blob.length;) {
        char *start = s + pos, *lf = memchr(start, '\n', blob.length - pos);
        size_t len = lf ? (size_t)(lf - start) : blob.length - pos;
        if (len > MAX_LINE) {
            e = WARD_TOO_LARGE;
            break;
        }
        pos += len + (size_t)(lf != NULL);
        if (lf && len && start[len - 1] == '\r')
            len--;
        start[len] = 0;
        where->line++;
        e = assign(cfg, start, where);
    }
    ward_err_t wipe = ward_free_zero(&blob.block);
    if (wipe != WARD_OK) {
        volatile unsigned char *p = blob.block.data;
        for (size_t i = 0; i < blob.block.capacity; i++)
            p[i] = 0;
        free(blob.block.data);
    }
    return e == WARD_OK ? wipe : e;
}

ward_err_t ward_config_read(ward_config_t *out, ward_dir_t root, ward_leaf_t file,
                            const ward_dir_t *fragments)
{
    if (!out)
        return WARD_INVALID;
    ward_config_t *tmp = calloc(1, sizeof(*tmp));
    if (!tmp)
        return WARD_NOMEM;
    ward_policy_init_default(&tmp->policy, WARD_ABI, sizeof(tmp->policy));
    ward_names_t names = {0};
    ward_origin_t source = {.fragment = 1};
    size_t remaining = MAX_CONFIG_BYTES;
    ward_err_t e = fragments ? ward_fs_list_conf_d(*fragments, MAX_FRAGMENTS,
                                                   MAX_FRAGMENTS * WARD_NAME_CAP, &names)
                             : WARD_OK;
    for (size_t i = 0; e == WARD_OK && i < names.count; i++) {
        ward_leaf_t name = {names.names[i], strlen(names.names[i])};
        e = read_part(tmp, *fragments, name, &source, &remaining);
    }
    ward_fs_free_names(&names);
    source.fragment = 0;
    if (e == WARD_OK)
        e = read_part(tmp, root, file, &source, &remaining);
    if (e == WARD_OK)
        e = ward_policy_validate(&tmp->policy);
    if (e == WARD_OK)
        *out = *tmp;
    free(tmp);
    return e;
}
