#include "quality.h"
#include "paths.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef WARD_Q_CONFIG
/* Darwin /etc is a symlink. Use the physical system path without
 * relaxing the no-follow rule for explicit file names. */
#ifdef __APPLE__
#define WARD_Q_CONFIG "/private/etc/security/pwquality.conf"
#else
#define WARD_Q_CONFIG "/etc/security/pwquality.conf"
#endif
#endif

static int space(char c)
{
    return c == ' ' || c == '\t' || c == '\r';
}

static int parse(pwquality_settings_t *s, char *data, const char *file, size_t line, void **detail)
{
    char *end = strchr(data, '#');
    if (!end)
        end = data + strlen(data);
    while (end > data && space(end[-1]))
        end--;
    *end = 0;
    while (space(*data))
        data++;
    if (!*data)
        return 0;
    char *key_end = data;
    while (*key_end && !space(*key_end) && *key_end != '=')
        key_end++;
    /* An empty key is an unknown setting in 1.4.5, including its detail. */
    char *value = key_end;
    while (space(*value))
        value++;
    if (*value == '=')
        value++;
    while (space(*value))
        value++;
    *key_end = 0;
    int code = q_assign(s, data, (size_t)(key_end - data), value, file, line);
    return code ? q_detail(detail, code, data, 0) : 0;
}

static int read_one(pwquality_settings_t *s, ward_dir_t dir, ward_leaf_t name, size_t *left,
                    int optional, void **detail)
{
    ward_blob_t blob;
    ward_err_t e = ward_fs_read_file(dir, name, *left, &blob);
    if (e == WARD_NOENT && optional)
        return 0;
    if (e)
        return e == WARD_NOMEM ? PWQ_ERROR_MEM_ALLOC : PWQ_ERROR_CFGFILE_OPEN;
    *left -= blob.length;
    int code = 0;
    char *next = blob.block.data;
    size_t remaining = blob.length;
    for (size_t row = 1; remaining && !code; row++) {
        char *lf = memchr(next, '\n', remaining);
        size_t len = lf ? (size_t)(lf - next) : remaining;
        if (len > Q_OPTION_MAX || memchr(next, 0, len)) {
            code = PWQ_ERROR_CFGFILE_MALFORMED;
            break;
        }
        next[len] = 0;
        code = parse(s, next, name.data, row, detail);
        size_t step = len + (lf ? 1u : 0u);
        remaining -= step;
        next += step;
    }
    if (ward_free_zero(&blob.block)) {
        /* A failed wipe leaves ownership here. Preserve any parse error. */
        volatile unsigned char *p = blob.block.data;
        for (size_t i = 0; i < blob.block.capacity; i++)
            p[i] = 0;
        free(blob.block.data);
        if (!code)
            code = PWQ_ERROR_FATAL_FAILURE;
    }
    return code;
}

static int fragments(pwquality_settings_t *s, ward_dir_t dir, ward_leaf_t file, size_t *left,
                     void **detail)
{
    char name[WARD_NAME_CAP + 2];
    memcpy(name, file.data, file.length);
    memcpy(name + file.length, ".d", 3);
    ward_dir_t sub;
    ward_err_t opened = compat_directory(dir.fd, name, &sub);
    if (opened)
        return opened == WARD_NOENT ? 0 : PWQ_ERROR_CFGFILE_OPEN;
    ward_names_t list = {0};
    ward_err_t e = ward_fs_list_conf_suffix(sub, 128, 32768, &list);
    int code = e == WARD_NOMEM ? PWQ_ERROR_MEM_ALLOC : e ? PWQ_ERROR_CFGFILE_OPEN : 0;
    for (size_t i = 0; !code && i < list.count; i++) {
        /* 1.4.5 requires the first ".conf" to end the name. Apply this
         * compatibility filter only after checking all suffix candidates. */
        const char *suffix = strstr(list.names[i], ".conf");
        if (!suffix || suffix[5])
            continue;
        ward_leaf_t leaf = {list.names[i], strlen(list.names[i])};
        code = read_one(s, sub, leaf, left, 0, detail);
    }
    ward_fs_free_names(&list);
    if (close(sub.fd) && !code)
        code = PWQ_ERROR_CFGFILE_OPEN;
    return code;
}

int pwquality_read_config(pwquality_settings_t *s, const char *file, void **detail)
{
    if (detail)
        *detail = NULL;
    if (!s)
        return PWQ_ERROR_FATAL_FAILURE;
    ward_dir_t dir;
    ward_leaf_t main;
    ward_err_t e = compat_parent(file ? file : WARD_Q_CONFIG, &dir, &main);
    if (!file && e == WARD_NOENT)
        return 0;
    if (e)
        return PWQ_ERROR_CFGFILE_OPEN;
    size_t left = 1048576;
    int code = fragments(s, dir, main, &left, detail);
    if (!code)
        code = read_one(s, dir, main, &left, !file, detail);
    if (close(dir.fd) && !code)
        code = PWQ_ERROR_CFGFILE_OPEN;
    return code;
}
