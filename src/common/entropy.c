#include "io_internal.h"

#include <errno.h>
#include <sys/types.h>
#if defined(__linux__)
#include <sys/random.h>
#elif defined(__APPLE__)
#include <sys/random.h>
#include <unistd.h>
#else
#error No approved entropy source
#endif

ssize_t ward_entropy_chunk(void *dst, size_t size)
{
#if defined(__linux__)
    return getrandom(dst, size, 0);
#else
    /* Apple HOST only, not a fallback after a Linux error. */
    return getentropy(dst, size) == 0 ? (ssize_t)size : -1;
#endif
}
