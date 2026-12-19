#ifndef DEV02_FIXTURE_H
#define DEV02_FIXTURE_H

#include "ward_io.h"
#include "ward_test.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define LEAF(text) ((ward_leaf_t){(text), sizeof(text) - 1})

static inline int matches(ward_dir_t dir, ward_leaf_t leaf, const char *text)
{
    ward_blob_t b;
    if (ward_fs_read_file(dir, leaf, 1024, &b) != WARD_OK) {
        return 0;
    }
    int ok = b.length == strlen(text) && b.block.capacity == b.length + 1 &&
             memcmp(b.block.data, text, b.block.capacity) == 0;
    return ward_free_zero(&b.block) == WARD_OK && ok;
}

static inline int seed_file(ward_dir_t dir, const char *name, const char *text)
{
    int fd = openat(dir.fd, name, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0) {
        return 0;
    }
    size_t length = strlen(text);
    int ok = fchmod(fd, 0600) == 0 && write(fd, text, length) == (ssize_t)length;
    return close(fd) == 0 && ok;
}

#endif
