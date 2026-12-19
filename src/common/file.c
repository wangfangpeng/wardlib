#include "io_internal.h"

#include <stdlib.h>
#include <string.h>

ward_err_t ward_fs_directory(ward_dir_t dir)
{
    if (dir.fd < 0 || dir.owner == (uid_t)-1) {
        return WARD_INVALID;
    }
    struct stat st;
    if (fstat(dir.fd, &st) < 0) {
        return ward_fs_error(errno);
    }
    if (!ward_trusted_dir(&st, dir.owner)) {
        return WARD_TRUST;
    }
    return WARD_OK;
}

ward_err_t ward_fs_leaf(ward_leaf_t leaf, char name[WARD_LEAF_MAX + 1])
{
    if (leaf.data == NULL || leaf.length == 0) {
        return WARD_INVALID;
    }
    if (leaf.length > WARD_LEAF_MAX) {
        return WARD_TOO_LARGE;
    }
    if (memchr(leaf.data, '/', leaf.length) != NULL || (leaf.length == 1 && leaf.data[0] == '.') ||
        (leaf.length == 2 && memcmp(leaf.data, "..", 2) == 0)) {
        return WARD_INVALID;
    }
    size_t written;
    return ward_str_copy(name, WARD_LEAF_MAX + 1, leaf.data, leaf.length, &written);
}

ward_err_t ward_fs_stat_leaf(ward_dir_t dir, const char *name, struct stat *info)
{
    if (fstatat(dir.fd, name, info, AT_SYMLINK_NOFOLLOW) < 0) {
        return errno == ENOENT ? WARD_NOENT : ward_fs_error(errno);
    }
    if (!S_ISREG(info->st_mode) || info->st_uid != dir.owner || (info->st_mode & 0022) != 0 ||
        info->st_size < 0) {
        return WARD_TRUST;
    }
    return WARD_OK;
}

int ward_fs_same_version(const struct stat *a, const struct stat *b)
{
#ifdef __APPLE__
    const struct timespec am = a->st_mtimespec, bm = b->st_mtimespec;
    const struct timespec ac = a->st_ctimespec, bc = b->st_ctimespec;
#else
    const struct timespec am = a->st_mtim, bm = b->st_mtim;
    const struct timespec ac = a->st_ctim, bc = b->st_ctim;
#endif
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_mode == b->st_mode &&
           a->st_uid == b->st_uid && a->st_gid == b->st_gid && a->st_size == b->st_size &&
           am.tv_sec == bm.tv_sec && am.tv_nsec == bm.tv_nsec && ac.tv_sec == bc.tv_sec &&
           ac.tv_nsec == bc.tv_nsec;
}

/* Never retry close. The first failure takes precedence over cleanup. */
static ward_err_t finish_fd(int fd, ward_err_t status)
{
    int saved = errno;
    if (close(fd) < 0 && status == WARD_OK) {
        return ward_fs_error(errno);
    }
    errno = saved;
    return status;
}

ward_err_t ward_fs_open_file(ward_dir_t dir, ward_leaf_t leaf, size_t limit, ward_file_t *file)
{
    if (file == NULL) {
        return WARD_INVALID;
    }
    *file = (ward_file_t){.fd = -1};
    char name[WARD_LEAF_MAX + 1];
    ward_err_t status = ward_fs_leaf(leaf, name);
    if (status == WARD_OK) {
        status = ward_fs_directory(dir);
    }
    struct stat before;
    if (status == WARD_OK) {
        status = ward_fs_stat_leaf(dir, name, &before);
    }
    if (status != WARD_OK) {
        return status;
    }
    if ((uintmax_t)before.st_size > limit || (uintmax_t)before.st_size >= SIZE_MAX) {
        return WARD_TOO_LARGE;
    }
    int fd = openat(dir.fd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) {
        return errno == ENOENT ? WARD_CONCURRENT_MOD : ward_fs_error(errno);
    }
    struct stat actual;
    if (fstat(fd, &actual) < 0) {
        return finish_fd(fd, ward_fs_error(errno));
    }
    if (!ward_fs_same_version(&before, &actual)) {
        return finish_fd(fd, WARD_CONCURRENT_MOD);
    }
    *file = (ward_file_t){fd, actual};
    return WARD_OK;
}

static ward_err_t check_version(const ward_file_t *file)
{
    struct stat now;
    if (fstat(file->fd, &now) < 0) {
        return ward_fs_error(errno);
    }
    return ward_fs_same_version(&file->info, &now) ? WARD_OK : WARD_CONCURRENT_MOD;
}

static ward_err_t read_exact(const ward_file_t *file, unsigned char *bytes, size_t length)
{
    if (lseek(file->fd, 0, SEEK_SET) < 0) {
        return ward_fs_error(errno);
    }
    /* Read through EOF, using the reserved terminator for a one-byte probe. */
    size_t done = 0;
    for (;;) {
        size_t left = length - done;
        size_t chunk = left > WARD_IO_CHUNK ? WARD_IO_CHUNK : left;
        ssize_t n = read(file->fd, bytes + done, chunk != 0 ? chunk : 1);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return ward_fs_error(errno);
        }
        if (n == 0) {
            if (left != 0) {
                return WARD_CONCURRENT_MOD;
            }
            bytes[length] = 0;
            return check_version(file);
        }
        if ((size_t)n > chunk) {
            return WARD_CONCURRENT_MOD;
        }
        done += (size_t)n;
    }
}

static void discard(ward_block_t *block)
{
    int saved = errno;
    ward_wipe_on_error(block->data, block->capacity);
    free(block->data);
    errno = saved;
}

ward_err_t ward_fs_read_opened(const ward_file_t *file, ward_blob_t *out)
{
    if (out == NULL) {
        return WARD_INVALID;
    }
    *out = (ward_blob_t){0};
    if (file == NULL || file->fd < 0 || !S_ISREG(file->info.st_mode) || file->info.st_size < 0 ||
        (uintmax_t)file->info.st_size >= SIZE_MAX) {
        return WARD_INVALID;
    }
    ward_err_t status = check_version(file);
    if (status != WARD_OK) {
        return status;
    }
    size_t length = (size_t)file->info.st_size;
    size_t capacity;
    status = ward_size_add(length, 1, &capacity);
    if (status != WARD_OK) {
        return status;
    }
    ward_block_t block = {malloc(capacity), capacity};
    if (block.data == NULL) {
        return WARD_NOMEM;
    }
    status = read_exact(file, block.data, length);
    if (status != WARD_OK) {
        discard(&block);
        return status;
    }
    *out = (ward_blob_t){block, length, file->info};
    return WARD_OK;
}

ward_err_t ward_fs_read_file(ward_dir_t dir, ward_leaf_t leaf, size_t limit, ward_blob_t *out)
{
    if (out == NULL) {
        return WARD_INVALID;
    }
    *out = (ward_blob_t){0};
    ward_file_t file;
    ward_err_t status = ward_fs_open_file(dir, leaf, limit, &file);
    if (status != WARD_OK) {
        return status;
    }
    ward_blob_t result;
    status = ward_fs_read_opened(&file, &result);
    status = finish_fd(file.fd, status);
    if (status != WARD_OK) {
        if (result.block.data != NULL) {
            discard(&result.block);
        }
        return status;
    }
    *out = result;
    return WARD_OK;
}
