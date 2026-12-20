#include "ward_io.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int pack_close(int);
ward_err_t pack_free(ward_block_t *);
ward_err_t pack_publish(ward_dir_t, ward_leaf_t, const void *, size_t, ward_publish_t,
                        ward_publish_result_t *);

static int inject(const char *mode)
{
    const char *value = getenv("WARD_PACK_FAULT");
    return value && !strcmp(value, mode);
}

int pack_close(int fd)
{
    static unsigned calls;
    calls++;
    int rc = close(fd);
    return (calls == 1 && inject("source")) || (calls == 2 && inject("destination")) ? -1 : rc;
}

ward_err_t pack_free(ward_block_t *block)
{
    return inject("wipe") ? WARD_INTERNAL : ward_free_zero(block);
}

ward_err_t pack_publish(ward_dir_t dir, ward_leaf_t name, const void *data, size_t length,
                        ward_publish_t opts, ward_publish_result_t *result)
{
    if (inject("verify")) {
        result->state = WARD_VERIFY;
        result->cleanup_errno = EIO;
        return WARD_IO;
    }
    return ward_fs_atomic_write(dir, name, data, length, opts, result);
}
