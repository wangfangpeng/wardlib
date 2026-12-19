#include "ward_common.h"

#include <limits.h>
#include <string.h>

#if CHAR_BIT != 8
#error The wire format requires 8-bit bytes
#endif

ward_err_t ward_size_add(size_t a, size_t b, size_t *result)
{
    if (result == NULL) {
        return WARD_INVALID;
    }
    *result = 0;
    if (b > SIZE_MAX - a) {
        return WARD_OVERFLOW;
    }
    *result = a + b;
    return WARD_OK;
}

ward_err_t ward_size_mul(size_t a, size_t b, size_t *result)
{
    if (result == NULL) {
        return WARD_INVALID;
    }
    *result = 0;
    if (a != 0 && b > SIZE_MAX / a) {
        return WARD_OVERFLOW;
    }
    *result = a * b;
    return WARD_OK;
}

/* Both regions are nonempty. The supported ABIs have flat byte addresses.
 * Subtract ordered integers instead of forming potentially wrapping ends. */
static int overlaps(const char *dst, size_t capacity, const char *src, size_t length)
{
    uintptr_t d = (uintptr_t)dst;
    uintptr_t s = (uintptr_t)src;
    return d <= s ? s - d < capacity : d - s < length;
}

ward_err_t ward_str_copy(char *dst, size_t capacity, const char *src, size_t length,
                         size_t *written)
{
    if (written != NULL) {
        *written = 0;
    }
    size_t need;
    ward_err_t status = ward_size_add(length, 1, &need);
    if (dst == NULL && capacity != 0) {
        return WARD_INVALID;
    }
    if (status != WARD_OK) {
        /* An unrepresentable view may alias dst. Do not touch either buffer. */
        return status;
    }
    if (capacity != 0 && src != NULL && length != 0 && overlaps(dst, capacity, src, length)) {
        /* Even clearing the destination could overwrite borrowed bytes. */
        return WARD_INVALID;
    }
    if (written == NULL || (length != 0 && src == NULL)) {
        status = WARD_INVALID;
    } else if (capacity < need) {
        status = WARD_TOO_LARGE;
    } else if (length != 0 && memchr(src, 0, length) != NULL) {
        status = WARD_EMBEDDED_NUL;
    }
    if (status != WARD_OK) {
        if (capacity != 0) {
            dst[0] = '\0';
        }
        return status;
    }
    if (length != 0) {
        memcpy(dst, src, length);
    }
    dst[length] = '\0';
    *written = length;
    return WARD_OK;
}

static ward_err_t field_bounds(const void *buffer, size_t size, size_t offset, size_t width)
{
    if (buffer == NULL || (width != 2 && width != 4 && width != 8)) {
        return WARD_INVALID;
    }
    if (offset > size || width > size - offset) {
        return WARD_TOO_LARGE;
    }
    return WARD_OK;
}

ward_err_t ward_load_le(const void *src, size_t size, size_t offset, size_t width, uint64_t *value)
{
    if (value == NULL) {
        return WARD_INVALID;
    }
    *value = 0;
    ward_err_t status = field_bounds(src, size, offset, width);
    if (status != WARD_OK) {
        return status;
    }
    const unsigned char *bytes = (const unsigned char *)src + offset;
    uint64_t decoded = 0;
    for (size_t i = 0; i < width; ++i) {
        decoded |= (uint64_t)bytes[i] << (8 * i);
    }
    *value = decoded;
    return WARD_OK;
}

ward_err_t ward_store_le(void *dst, size_t size, size_t offset, size_t width, uint64_t value)
{
    ward_err_t status = field_bounds(dst, size, offset, width);
    if (status != WARD_OK) {
        return status;
    }
    if (width < sizeof(value) && (value >> (8 * width)) != 0) {
        return WARD_OVERFLOW;
    }
    unsigned char *bytes = (unsigned char *)dst + offset;
    for (size_t i = 0; i < width; ++i) {
        bytes[i] = (unsigned char)(value >> (8 * i));
    }
    return WARD_OK;
}
