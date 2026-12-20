#include <sys/mman.h>
#include <errno.h>
static unsigned calls;
void *test_mmap(void *addr, size_t size, int prot, int flags, int fd, off_t offset)
{
    (void)addr;
    (void)size;
    (void)prot;
    (void)flags;
    (void)fd;
    (void)offset;
    calls++;
    errno = ENOMEM;
    return MAP_FAILED;
}
#define main exercise_load
int exercise_load(void);
#include "load.c"
#undef main
int main(void)
{
    WARD_CHECK(!exercise_load());
    WARD_CHECK(calls == 6);
    return 0;
}
