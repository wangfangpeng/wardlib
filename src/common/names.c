#include "io_internal.h"

#include <dirent.h>
#include <stdlib.h>
#include <string.h>

void ward_fs_free_names(ward_names_t *list)
{
    if (list != NULL) {
        for (size_t i = 0; i < list->count; ++i) {
            free(list->names[i]);
        }
        free(list->names);
        *list = (ward_names_t){0};
    }
}

static int compare_names(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static ward_err_t collect(ward_dir_t dir, DIR *stream, size_t max_count, size_t max_bytes,
                          int empty_stem, ward_names_t *list)
{
    size_t slots = 0;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(stream);
        if (entry == NULL) {
            return errno == 0 ? WARD_OK : ward_fs_error(errno);
        }
        const char *name = entry->d_name;
        size_t n = strlen(name);
        if (n < 5 || (n == 5 && !empty_stem) || memcmp(name + n - 5, ".conf", 5) != 0) {
            continue;
        }
        if (n > WARD_LEAF_MAX || list->count >= max_count || n >= max_bytes - list->bytes) {
            return WARD_TOO_LARGE;
        }
        struct stat info;
        ward_err_t status = ward_fs_stat_leaf(dir, name, &info);
        if (status != WARD_OK) {
            return status == WARD_NOENT ? WARD_CONCURRENT_MOD : status;
        }
        if (list->count == slots) {
            size_t step = slots == 0 ? 8 : slots;
            size_t room = max_count - slots;
            slots += step < room ? step : room;
            size_t size;
            status = ward_size_mul(slots, sizeof(*list->names), &size);
            if (status != WARD_OK) {
                return status;
            }
            char **more = realloc(list->names, size);
            if (more == NULL) {
                return WARD_NOMEM;
            }
            list->names = more;
        }
        char *copy = malloc(n + 1);
        if (copy == NULL) {
            return WARD_NOMEM;
        }
        memcpy(copy, name, n + 1);
        list->names[list->count++] = copy;
        list->bytes += n + 1;
    }
}

static ward_err_t list_conf(ward_dir_t dir, size_t max_count, size_t max_bytes, int empty_stem,
                            ward_names_t *out)
{
    if (out == NULL) {
        return WARD_INVALID;
    }
    *out = (ward_names_t){0};
    ward_err_t status = ward_fs_directory(dir);
    if (status != WARD_OK) {
        return status;
    }
    /* A dup would share the caller's directory offset. */
    int fd = openat(dir.fd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return ward_fs_error(errno);
    }
    struct stat before, after;
    if (fstat(fd, &before) < 0) {
        status = ward_fs_error(errno);
    } else if (!ward_trusted_dir(&before, dir.owner)) {
        status = WARD_TRUST;
    }
    DIR *stream = status == WARD_OK ? fdopendir(fd) : NULL;
    if (stream == NULL) {
        int saved = errno;
        close(fd);
        errno = saved;
        return status == WARD_OK ? ward_fs_error(saved) : status;
    }
    /* The stream now owns the descriptor. Only use its borrowed handle. */
    ward_names_t list = {0};
    status = collect(dir, stream, max_count, max_bytes, empty_stem, &list);
    if (status == WARD_OK) {
        int borrowed = dirfd(stream);
        if (borrowed < 0 || fstat(borrowed, &after) < 0) {
            status = ward_fs_error(errno);
        } else if (!ward_fs_same_version(&before, &after)) {
            status = WARD_CONCURRENT_MOD;
        }
    }
    int saved = errno;
    if (closedir(stream) < 0 && status == WARD_OK) {
        saved = errno;
        status = ward_fs_error(saved);
    }
    if (status == WARD_OK && list.count > 1) {
        qsort(list.names, list.count, sizeof(*list.names), compare_names);
        for (size_t i = 1; i < list.count; ++i) {
            if (strcmp(list.names[i - 1], list.names[i]) == 0) {
                status = WARD_CONCURRENT_MOD;
                break;
            }
        }
    }
    if (status != WARD_OK) {
        ward_fs_free_names(&list);
        errno = saved;
        return status;
    }
    *out = list;
    return WARD_OK;
}

ward_err_t ward_fs_list_conf_d(ward_dir_t dir, size_t max_count, size_t max_bytes,
                               ward_names_t *out)
{
    return list_conf(dir, max_count, max_bytes, 0, out);
}

ward_err_t ward_fs_list_conf_suffix(ward_dir_t dir, size_t max_count, size_t max_bytes,
                                    ward_names_t *out)
{
    return list_conf(dir, max_count, max_bytes, 1, out);
}
