#include "paths.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

ward_err_t compat_directory(int base, const char *component, ward_dir_t *dir)
{
    int fd = openat(base, component, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0)
        return errno == ENOENT ? WARD_NOENT : WARD_IO;
    struct stat st;
    if (fstat(fd, &st) || !S_ISDIR(st.st_mode) || (st.st_uid != 0 && st.st_uid != geteuid()) ||
        (st.st_mode & 0022)) {
        close(fd);
        return WARD_TRUST;
    }
    *dir = (ward_dir_t){fd, st.st_uid};
    return WARD_OK;
}

ward_err_t compat_parent(const char *path, ward_dir_t *dir, ward_leaf_t *leaf)
{
    if (!path || !*path || strnlen(path, WARD_INPUT_MAX + 1) > WARD_INPUT_MAX)
        return WARD_INVALID;
    const char *part = path + (path[0] == '/');
    ward_dir_t current;
    ward_err_t e = compat_directory(AT_FDCWD, path[0] == '/' ? "/" : ".", &current);
    if (e)
        return e;
    for (;;) {
        const char *end = strchr(part, '/');
        size_t n = end ? (size_t)(end - part) : strlen(part);
        if (!n || n >= WARD_NAME_CAP || (n == 1 && part[0] == '.') ||
            (n == 2 && !memcmp(part, "..", 2))) {
            close(current.fd);
            return WARD_INVALID;
        }
        if (!end) {
            *dir = current;
            *leaf = (ward_leaf_t){part, n};
            return WARD_OK;
        }
        char component[WARD_NAME_CAP];
        memcpy(component, part, n);
        component[n] = 0;
        ward_dir_t next;
        e = compat_directory(current.fd, component, &next);
        if (close(current.fd) && !e) {
            close(next.fd);
            return WARD_IO;
        }
        if (e)
            return e;
        current = next;
        part = end + 1;
    }
}
