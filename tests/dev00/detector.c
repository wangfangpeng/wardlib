/* Isolated detector self-test, built only for the selected sanitizer. */
#include <limits.h>
#include <stdlib.h>

int main(void)
{
#ifdef TEST_ASAN
    volatile int *values = malloc(sizeof(*values));
    if (!values) {
        return 2;
    }
    volatile int index = 1;
    values[index] = 0;
    free((void *)values);
#elif defined(TEST_UBSAN)
    volatile int limit = INT_MAX;
    return limit + 1;
#else
#error Select a detector
#endif
    return 0;
}
