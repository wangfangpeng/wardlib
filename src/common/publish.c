#include "io_internal.h"

#include <stdio.h>
#include <string.h>

enum { TOKEN_SIZE = 16, TEMP_SIZE = 6 + 2 * TOKEN_SIZE + 1, MAX_TRIES = 8 };

static ward_err_t check_target(ward_dir_t dir, const char *name, const struct stat *expected)
{
    ward_err_t status = ward_fs_directory(dir);
    if (status != WARD_OK) {
        return status;
    }
    struct stat actual;
    status = ward_fs_stat_leaf(dir, name, &actual);
    if (status == WARD_NOENT) {
        errno = 0;
        return expected == NULL ? WARD_OK : WARD_CONCURRENT_MOD;
    }
    if (status != WARD_OK) {
        return status;
    }
    if (expected == NULL || !ward_fs_same_version(expected, &actual)) {
        return WARD_CONCURRENT_MOD;
    }
    return WARD_OK;
}

static ward_err_t create_temp(ward_dir_t dir, const char *target, char temp[TEMP_SIZE], int *fd)
{
    static const char hex[] = "0123456789abcdef";
    memcpy(temp, ".ward-", 6);
    for (unsigned attempt = 0; attempt < MAX_TRIES; ++attempt) {
        unsigned char token[TOKEN_SIZE];
        ward_err_t status = ward_rand_bytes(token, sizeof(token));
        if (status != WARD_OK) {
            return status;
        }
        for (size_t i = 0; i < TOKEN_SIZE; ++i) {
            temp[6 + 2 * i] = hex[token[i] >> 4];
            temp[7 + 2 * i] = hex[token[i] & 15];
        }
        temp[TEMP_SIZE - 1] = 0;
        if (strcmp(temp, target) == 0) {
            continue;
        }
        *fd = openat(dir.fd, temp, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (*fd >= 0) {
            return WARD_OK;
        }
        if (errno != EEXIST) {
            return ward_fs_error(errno);
        }
    }
    errno = EEXIST;
    return WARD_CONCURRENT_MOD;
}

static ward_err_t prepare(int fd, uid_t owner, ward_publish_t options, const void *data,
                          size_t length, struct stat *ready)
{
    /* Keep incomplete content private, including after a failed write. */
    const unsigned char *bytes = data;
    size_t done = 0;
    while (done < length) {
        size_t left = length - done;
        size_t chunk = left > WARD_IO_CHUNK ? WARD_IO_CHUNK : left;
        ssize_t n = write(fd, bytes + done, chunk);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return ward_fs_error(errno);
        }
        if (n == 0 || (size_t)n > chunk) {
            errno = EIO;
            return WARD_IO;
        }
        done += (size_t)n;
    }
    if (fchown(fd, owner, options.group) < 0 || fchmod(fd, options.mode) < 0 ||
        fstat(fd, ready) < 0) {
        return ward_fs_error(errno);
    }
    if (!S_ISREG(ready->st_mode) || ready->st_nlink != 1 || ready->st_uid != owner ||
        ready->st_gid != options.group || (ready->st_mode & 07777) != options.mode ||
        ready->st_size < 0 || (uintmax_t)ready->st_size != length) {
        errno = 0;
        return WARD_TRUST;
    }
    return fsync(fd) < 0 ? ward_fs_error(errno) : WARD_OK;
}

static int own_temp(ward_dir_t dir, const char *temp, const struct stat *created)
{
    struct stat actual;
    if (fstatat(dir.fd, temp, &actual, AT_SYMLINK_NOFOLLOW) < 0) {
        return 0;
    }
    if (!S_ISREG(actual.st_mode) || actual.st_dev != created->st_dev ||
        actual.st_ino != created->st_ino || actual.st_nlink != 1) {
        errno = EBUSY;
        return 0;
    }
    return 1;
}

static void cleanup(ward_dir_t dir, const char *temp, const struct stat *created,
                    ward_publish_result_t *result)
{
    if (!own_temp(dir, temp, created) || unlinkat(dir.fd, temp, 0) < 0) {
        if (result->cleanup_errno == 0) {
            result->cleanup_errno = errno;
        }
    }
}

ward_err_t ward_fs_atomic_write(ward_dir_t dir, ward_leaf_t leaf, const void *data, size_t length,
                                ward_publish_t options, ward_publish_result_t *result)
{
    if (result == NULL) {
        return WARD_INVALID;
    }
    *result = (ward_publish_result_t){.state = WARD_UNPUBLISHED};
    if ((data == NULL && length != 0) || options.group == (gid_t)-1 ||
        (options.mode & ~0644u) != 0) {
        return WARD_INVALID;
    }
    char name[WARD_LEAF_MAX + 1], temp[TEMP_SIZE];
    ward_err_t status = ward_fs_leaf(leaf, name);
    if (status != WARD_OK) {
        return status;
    }
    errno = 0;
    status = check_target(dir, name, options.expected);
    int fd = -1;
    if (status == WARD_OK) {
        status = create_temp(dir, name, temp, &fd);
    }
    if (status != WARD_OK) {
        result->cause_errno = errno;
        return status;
    }

    struct stat created, ready;
    if (fstat(fd, &created) < 0) {
        /* No reliable identity for unlink. Report the possible orphan. */
        result->cause_errno = errno;
        result->cleanup_errno = EBUSY;
        close(fd);
        return ward_fs_error(result->cause_errno);
    }
    status = prepare(fd, dir.owner, options, data, length, &ready);
    if (status != WARD_OK) {
        result->cause_errno = errno;
    }
    if (close(fd) < 0) {
        if (status == WARD_OK) {
            result->cause_errno = errno;
            status = ward_fs_error(errno);
        } else {
            result->cleanup_errno = errno;
        }
    }
    if (status == WARD_OK) {
        errno = 0;
        status = check_target(dir, name, options.expected);
        struct stat named;
        if (status == WARD_OK) {
            status = ward_fs_stat_leaf(dir, temp, &named);
            if (status == WARD_NOENT ||
                (status == WARD_OK &&
                 (named.st_nlink != 1 || !ward_fs_same_version(&ready, &named)))) {
                status = WARD_CONCURRENT_MOD;
            }
        }
        if (status != WARD_OK) {
            result->cause_errno = errno;
        }
    }
    if (status != WARD_OK) {
        cleanup(dir, temp, &created, result);
        return status;
    }

    if (renameat(dir.fd, temp, dir.fd, name) < 0) {
        result->cause_errno = errno;
        /* On ambiguous failure, never undo or repeat a possible replacement. */
        if (own_temp(dir, temp, &created) && check_target(dir, name, options.expected) == WARD_OK) {
            cleanup(dir, temp, &created, result);
            return ward_fs_error(result->cause_errno);
        }
        result->state = WARD_VERIFY;
        return WARD_UNCERTAIN;
    }
    if (fsync(dir.fd) < 0) {
        result->cause_errno = errno;
        result->state = WARD_VERIFY;
        return WARD_UNCERTAIN;
    }
    result->state = WARD_DURABLE;
    return WARD_OK;
}
