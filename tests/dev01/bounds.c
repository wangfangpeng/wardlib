#include "ward_common.h"
#include "ward_test.h"

#include <string.h>

int main(void)
{
    size_t n = 17;
    WARD_CHECK(ward_size_add(1, 1, NULL) == WARD_INVALID);
    WARD_CHECK(ward_size_add(0, SIZE_MAX, &n) == WARD_OK && n == SIZE_MAX);
    WARD_CHECK(ward_size_add(SIZE_MAX - 1, 1, &n) == WARD_OK && n == SIZE_MAX);
    WARD_CHECK(ward_size_add(SIZE_MAX, 1, &n) == WARD_OVERFLOW && n == 0);
    WARD_CHECK(ward_size_mul(1, 1, NULL) == WARD_INVALID);
    n = 17;
    WARD_CHECK(ward_size_mul(0, SIZE_MAX, &n) == WARD_OK && n == 0);
    n = 17;
    WARD_CHECK(ward_size_mul(SIZE_MAX, 0, &n) == WARD_OK && n == 0);
    WARD_CHECK(ward_size_mul(1, SIZE_MAX, &n) == WARD_OK && n == SIZE_MAX);
    WARD_CHECK(ward_size_mul(SIZE_MAX / 2, 2, &n) == WARD_OK && n == SIZE_MAX - 1);
    WARD_CHECK(ward_size_mul(SIZE_MAX / 2 + 1, 2, &n) == WARD_OVERFLOW && n == 0);

    const char raw[] = {'a', 'b', 'c'};
    const char embedded[] = {'a', 0, 'b'};
    char dst[5] = "XXXX";
    n = 17;
    WARD_CHECK(ward_str_copy(NULL, 0, NULL, 0, &n) == WARD_TOO_LARGE && n == 0);
    n = 17;
    WARD_CHECK(ward_str_copy(dst, 0, raw, 3, &n) == WARD_TOO_LARGE && n == 0 && dst[0] == 'X');
    n = 17;
    WARD_CHECK(ward_str_copy(NULL, 1, raw, 3, &n) == WARD_INVALID && n == 0);
    n = 17;
    WARD_CHECK(ward_str_copy(dst, 1, NULL, 0, &n) == WARD_OK && n == 0 && dst[0] == 0);
    dst[0] = 'Y';
    n = 17;
    WARD_CHECK(ward_str_copy(dst, 1, dst, 0, &n) == WARD_OK && n == 0 && dst[0] == 0);
    WARD_CHECK(ward_str_copy(dst, 4, raw, 3, &n) == WARD_OK && n == 3);
    WARD_CHECK(memcmp(dst, "abc", 4) == 0);
    WARD_CHECK(ward_str_copy(dst, 3, raw, 3, &n) == WARD_TOO_LARGE && n == 0);
    WARD_CHECK(dst[0] == 0 && dst[1] == 'b' && dst[2] == 'c');
    dst[0] = 'Z';
    n = 17;
    WARD_CHECK(ward_str_copy(dst, 4, raw, SIZE_MAX, &n) == WARD_OVERFLOW && n == 0);
    WARD_CHECK(dst[0] == 'Z');
    n = 17;
    WARD_CHECK(ward_str_copy(dst, 4, dst, SIZE_MAX, &n) == WARD_OVERFLOW && n == 0);
    WARD_CHECK(dst[0] == 'Z');
    n = 17;
    WARD_CHECK(ward_str_copy(dst, 4, NULL, 1, &n) == WARD_INVALID && n == 0 && dst[0] == 0);
    dst[0] = 'X';
    WARD_CHECK(ward_str_copy(dst, 4, raw, 3, NULL) == WARD_INVALID && dst[0] == 0);
    dst[0] = 'X';
    n = 17;
    WARD_CHECK(ward_str_copy(dst, 4, embedded, 3, &n) == WARD_EMBEDDED_NUL && n == 0);
    WARD_CHECK(dst[0] == 0);

    char adjacent[] = "abcdefg";
    WARD_CHECK(ward_str_copy(adjacent + 3, 4, adjacent, 3, &n) == WARD_OK && n == 3);
    WARD_CHECK(ward_str_copy(adjacent, 3, adjacent + 3, 2, &n) == WARD_OK && n == 2);
    char original[sizeof(adjacent)];
    memcpy(original, adjacent, sizeof(adjacent));
    WARD_CHECK(ward_str_copy(adjacent, 4, adjacent + 1, 2, &n) == WARD_INVALID && n == 0);
    WARD_CHECK(memcmp(original, adjacent, sizeof(original)) == 0);
    n = 17;
    WARD_CHECK(ward_str_copy(adjacent + 1, 4, adjacent, 2, &n) == WARD_INVALID && n == 0);
    WARD_CHECK(memcmp(original, adjacent, sizeof(original)) == 0);
    n = 17;
    WARD_CHECK(ward_str_copy(adjacent, 4, adjacent, 2, &n) == WARD_INVALID && n == 0);
    WARD_CHECK(memcmp(original, adjacent, sizeof(original)) == 0);
    return 0;
}
