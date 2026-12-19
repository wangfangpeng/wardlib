/* Apple host fault injection. This binary never links the normal archive. */
#include "ward_common.h"
#include "ward_test.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

static unsigned calls;

errno_t dev01_reject_wipe(void *ptr, rsize_t capacity, int byte, rsize_t length)
{
    (void)ptr;
    (void)capacity;
    (void)byte;
    (void)length;
    ++calls;
    return EINVAL;
}

int main(void)
{
    ward_block_t block = {malloc(12), 12};
    WARD_CHECK(block.data != NULL);
    void *original = block.data;
    WARD_CHECK(ward_memzero(original, SIZE_MAX) == WARD_TOO_LARGE);
    WARD_CHECK(calls == 0);
    WARD_CHECK(ward_free_zero(&block) == WARD_INTERNAL);
    WARD_CHECK(block.data == original && block.capacity == 12 && calls == 1);
    free(original);
    return 0;
}
