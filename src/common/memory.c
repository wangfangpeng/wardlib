#include "ward_common.h"

#include <stdlib.h>
#include <string.h>

ward_err_t ward_memzero(void *data, size_t length)
{
    if (length == 0) {
        return WARD_OK;
    }
    if (data == NULL) {
        return WARD_INVALID;
    }
#if defined(WARD_DEV01_APPLE_HOST)
#ifndef __APPLE__
#error The memset_s adapter is restricted to Apple host tests
#endif
    /* Host validation only. Target builds require explicit_bzero. */
    if (length > RSIZE_MAX) {
        return WARD_TOO_LARGE;
    }
    if (memset_s(data, length, 0, length) != 0) {
        return WARD_INTERNAL;
    }
#else
    explicit_bzero(data, length);
#endif
    return WARD_OK;
}

ward_err_t ward_free_zero(ward_block_t *block)
{
    if (block == NULL || (block->capacity == 0 && block->data != NULL)) {
        return WARD_INVALID;
    }
    ward_err_t status = ward_memzero(block->data, block->capacity);
    if (status != WARD_OK) {
        return status;
    }
    free(block->data);
    *block = (ward_block_t){0};
    return WARD_OK;
}

ward_err_t ward_ct_memcmp(const void *a, const void *b, size_t length, int *equal)
{
    if (equal == NULL) {
        return WARD_INVALID;
    }
    *equal = 0;
    if (length != 0 && (a == NULL || b == NULL)) {
        return WARD_INVALID;
    }

    /* Preserve both byte reads for every public index, even after a mismatch. */
    const volatile unsigned char *left = a;
    const volatile unsigned char *right = b;
    unsigned diff = 0;
    for (size_t i = 0; i < length; ++i) {
        diff |= (unsigned)(left[i] ^ right[i]);
    }
    *equal = (diff == 0);
    return WARD_OK;
}
