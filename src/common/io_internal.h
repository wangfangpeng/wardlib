#ifndef WARD_IO_INTERNAL_H
#define WARD_IO_INTERNAL_H

#include "ward_io.h"

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

enum { WARD_LEAF_MAX = 255, WARD_IO_CHUNK = 65536 };

ssize_t ward_entropy_chunk(void *dst, size_t size);

/* A failed operation cannot return a partially filled buffer. */
static inline void ward_wipe_on_error(void *data, size_t size)
{
    if (ward_memzero(data, size) != WARD_OK) {
        volatile unsigned char *p = data;
        for (size_t i = 0; i < size; ++i) {
            p[i] = 0;
        }
    }
}

static inline int ward_trusted_dir(const struct stat *st, uid_t owner)
{
    return S_ISDIR(st->st_mode) && st->st_uid == owner && (st->st_mode & 0022) == 0;
}

ward_err_t ward_fs_directory(ward_dir_t dir);
ward_err_t ward_fs_leaf(ward_leaf_t leaf, char name[WARD_LEAF_MAX + 1]);
ward_err_t ward_fs_stat_leaf(ward_dir_t dir, const char *name, struct stat *info);
int ward_fs_same_version(const struct stat *a, const struct stat *b);

static inline ward_err_t ward_fs_error(int number)
{
    /* Only a failed lookup of the requested leaf may signal absence. */
    if (number == ENOENT) {
        return WARD_IO;
    }
    if (number == ELOOP) {
        return WARD_TRUST;
    }
    ward_err_t status = ward_err_from_errno(number);
    return status == WARD_OK || status == WARD_INTERNAL ? WARD_IO : status;
}

#endif
