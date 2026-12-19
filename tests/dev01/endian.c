#include "ward_common.h"
#include "ward_test.h"

#include <string.h>

int main(void)
{
    const unsigned char pattern[] = {1, 2, 3, 4, 5, 6, 7, 8};
    const uint64_t full = UINT64_C(0x0807060504030201);
    unsigned char bytes[10];
    uint64_t value = 1;
    for (size_t width = 2; width <= 8; width *= 2) {
        uint64_t max = UINT64_MAX >> (8 * (8 - width));
        memset(bytes, 0xa5, sizeof(bytes));
        WARD_CHECK(ward_store_le(bytes, width + 1, 1, width, full & max) == WARD_OK);
        WARD_CHECK(bytes[0] == 0xa5 && bytes[width + 1] == 0xa5);
        WARD_CHECK(memcmp(bytes + 1, pattern, width) == 0);
        WARD_CHECK(ward_load_le(bytes, width + 1, 1, width, &value) == WARD_OK);
        WARD_CHECK(value == (full & max));
        WARD_CHECK(ward_store_le(bytes, width, 0, width, max) == WARD_OK);
        WARD_CHECK(ward_load_le(bytes, width, 0, width, &value) == WARD_OK && value == max);
        unsigned char before[sizeof(bytes)];
        memcpy(before, bytes, sizeof(bytes));
        if (width < 8) {
            WARD_CHECK(ward_store_le(bytes, width, 0, width, max + 1) == WARD_OVERFLOW);
        }
        WARD_CHECK(ward_store_le(bytes, width, 1, width, 0) == WARD_TOO_LARGE);
        WARD_CHECK(ward_store_le(bytes, width, SIZE_MAX, width, 0) == WARD_TOO_LARGE);
        WARD_CHECK(memcmp(before, bytes, sizeof(bytes)) == 0);
        WARD_CHECK(ward_load_le(bytes, width, 1, width, &value) == WARD_TOO_LARGE && value == 0);
        value = 1;
        WARD_CHECK(ward_load_le(bytes, 0, SIZE_MAX, width, &value) == WARD_TOO_LARGE && value == 0);
    }
    WARD_CHECK(ward_store_le(NULL, 0, 0, 2, 1) == WARD_INVALID);
    WARD_CHECK(ward_store_le(bytes, 8, 0, 3, 1) == WARD_INVALID);
    value = 1;
    WARD_CHECK(ward_load_le(NULL, 8, 0, 8, &value) == WARD_INVALID && value == 0);
    WARD_CHECK(ward_load_le(bytes, 8, 0, 8, NULL) == WARD_INVALID);
    value = 1;
    WARD_CHECK(ward_load_le(bytes, 8, 0, SIZE_MAX, &value) == WARD_INVALID && value == 0);
    return 0;
}
