#include "ward_common.h"
#include "ward_test.h"

#include <errno.h>
#include <pthread.h>
#include <string.h>
#include <unistd.h>

static void *run(void *argument)
{
    const int number = *(int *)argument;
    const char *name = number == ENOMEM ? "NOMEM" : "NOENT";
    for (unsigned i = 0; i < 10000; ++i) {
        ward_error_t first = {0};
        unsigned char bytes[] = {0, 0, 0, 0};
        int equal;
        errno = number;
        ward_err_t primary = ward_record_errno(&first, errno);
        /* Simulate a failed cleanup without opening any file. */
        if (close(-1) != -1 || errno != EBADF || ward_record_errno(&first, errno) != primary ||
            first.saved_errno != number || strcmp(ward_err_name(first.code), name) != 0 ||
            ward_ct_memcmp(bytes, bytes, sizeof(bytes), &equal) != WARD_OK || equal != 1 ||
            ward_memzero(bytes, sizeof(bytes)) != WARD_OK) {
            return argument;
        }
    }
    return NULL;
}

int main(void)
{
    pthread_t threads[8];
    int numbers[8];
    for (size_t i = 0; i < 8; ++i) {
        numbers[i] = i % 2 == 0 ? ENOMEM : ENOENT;
        WARD_CHECK(pthread_create(&threads[i], NULL, run, &numbers[i]) == 0);
    }
    for (size_t i = 0; i < 8; ++i) {
        void *failure = NULL;
        WARD_CHECK(pthread_join(threads[i], &failure) == 0 && failure == NULL);
    }
    return 0;
}
