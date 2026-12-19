#include "ward_common.h"
#include "ward_test.h"

#include <string.h>

int main(void)
{
    int equal = 9;
    unsigned char a[258], b[258];
    for (size_t i = 0; i < sizeof(a); ++i) {
        a[i] = (unsigned char)i;
    }
    memcpy(b, a, sizeof(a));
    WARD_CHECK(ward_ct_memcmp(a, b, 1, NULL) == WARD_INVALID);
    WARD_CHECK(ward_ct_memcmp(NULL, NULL, 0, &equal) == WARD_OK && equal == 1);
    WARD_CHECK(ward_ct_memcmp(NULL, b, 1, &equal) == WARD_INVALID && equal == 0);
    equal = 1;
    WARD_CHECK(ward_ct_memcmp(a, NULL, 1, &equal) == WARD_INVALID && equal == 0);
    WARD_CHECK(ward_ct_memcmp(a, a, sizeof(a), &equal) == WARD_OK && equal == 1);
    for (size_t n = 1; n < sizeof(a); ++n) {
        WARD_CHECK(ward_ct_memcmp(a + 1, b + 1, n, &equal) == WARD_OK && equal == 1);
        for (size_t i = 1; i <= n; ++i) {
            b[i] ^= 0x80;
            WARD_CHECK(ward_ct_memcmp(a + 1, b + 1, n, &equal) == WARD_OK && equal == 0);
            WARD_CHECK(ward_ct_memcmp(a + 1, b + 1, i - 1, &equal) == WARD_OK && equal == 1);
            b[i] ^= 0x80;
        }
    }
    b[0] ^= 1;
    b[sizeof(b) - 1] ^= 1;
    WARD_CHECK(ward_ct_memcmp(a, b, sizeof(a), &equal) == WARD_OK && equal == 0);
    return 0;
}
