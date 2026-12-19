#include "io_internal.h"

ward_err_t ward_rand_bytes(void *data, size_t length)
{
    if (length != 0 && data == NULL) {
        return WARD_INVALID;
    }
    unsigned char *dst = data;
    size_t done = 0;
    while (done < length) {
        size_t chunk = length - done;
        if (chunk > 256) {
            chunk = 256;
        }
        ssize_t n = ward_entropy_chunk(dst + done, chunk);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0 || (size_t)n > chunk) {
            int saved = n < 0 ? errno : EIO;
            ward_wipe_on_error(data, length);
            errno = saved;
            return WARD_ENTROPY;
        }
        done += (size_t)n;
    }
    return WARD_OK;
}
