/* Exercise the platform adapter itself, without linking any mock into common. */
#include "io_internal.h"
#include "ward_test.h"

#include <sys/random.h>
#include <string.h>

static unsigned calls;
static size_t largest;
static unsigned options;

static int fill(void *data, size_t size)
{
    ++calls;
    if (size > largest) {
        largest = size;
    }
    if (calls == 1) {
        errno = EINTR;
        return -1;
    }
    if (calls == 3) {
        errno = EIO;
        return -1;
    }
    memset(data, 0xa5, size);
    return 0;
}

#ifdef __linux__
ssize_t dev02_getrandom(void *data, size_t size, unsigned int flags)
{
    options |= flags;
    return fill(data, size) == 0 ? (ssize_t)size : -1;
}
#else
int dev02_getentropy(void *data, size_t size)
{
    return fill(data, size);
}
#endif

int main(void)
{
    unsigned char data[513];
    memset(data, 1, sizeof(data));
    WARD_CHECK(ward_rand_bytes(data, sizeof(data)) == WARD_ENTROPY && errno == EIO);
    WARD_CHECK(options == 0 && calls == 3 && largest == 256);
    for (size_t i = 0; i < sizeof(data); ++i) {
        WARD_CHECK(data[i] == 0);
    }
    return 0;
}
