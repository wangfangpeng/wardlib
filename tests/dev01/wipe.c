#include "ward_common.h"
#include "ward_test.h"

#include <stdlib.h>
#include <string.h>

int main(void)
{
    unsigned char data[259];
    memset(data, 0xa5, sizeof(data));
    WARD_CHECK(ward_memzero(NULL, 0) == WARD_OK);
    WARD_CHECK(ward_memzero(NULL, 1) == WARD_INVALID);
    WARD_CHECK(ward_memzero(data, 0) == WARD_OK);
    WARD_CHECK(ward_memzero(data + 1, sizeof(data) - 2) == WARD_OK);
    WARD_CHECK(data[0] == 0xa5 && data[sizeof(data) - 1] == 0xa5);
    for (size_t i = 1; i < sizeof(data) - 1; ++i) {
        WARD_CHECK(data[i] == 0);
    }

    WARD_CHECK(ward_free_zero(NULL) == WARD_INVALID);
    ward_block_t malformed = {NULL, 9};
    WARD_CHECK(ward_free_zero(&malformed) == WARD_INVALID);
    WARD_CHECK(malformed.data == NULL && malformed.capacity == 9);
    ward_block_t block = {malloc(257), 257};
    WARD_CHECK(block.data != NULL);
    memset(block.data, 0xa5, block.capacity);
    ward_block_t no_capacity = {block.data, 0};
    WARD_CHECK(ward_free_zero(&no_capacity) == WARD_INVALID);
    WARD_CHECK(no_capacity.data == block.data && no_capacity.capacity == 0);
    WARD_CHECK(ward_free_zero(&block) == WARD_OK);
    WARD_CHECK(block.data == NULL && block.capacity == 0);
    WARD_CHECK(ward_free_zero(&block) == WARD_OK);
    return 0;
}
