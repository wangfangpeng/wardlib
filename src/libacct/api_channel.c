#include "api_channel.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

uint64_t ac_api_millis(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) || t.tv_sec < 0 || t.tv_nsec < 0 ||
        t.tv_nsec >= 1000000000L || (uint64_t)t.tv_sec > (UINT64_MAX - 999) / 1000)
        return 0;
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}

ac_exec_io ac_api_pull(int fd, uint64_t deadline, unsigned char *out, size_t capacity, size_t *used)
{
    if (!used)
        return AC_EX_ERROR;
    *used = 0;
    if (fd < 0 || !out || !capacity || capacity > AC_EXEC_HEADER)
        return AC_EX_ERROR;
    struct stat st;
    int flags = fcntl(fd, F_GETFL), desc = fcntl(fd, F_GETFD);
    if (flags < 0 || desc < 0 || !(desc & FD_CLOEXEC) || !(flags & O_NONBLOCK) ||
        (flags & O_ACCMODE) != O_RDONLY || fstat(fd, &st) || !S_ISFIFO(st.st_mode))
        return AC_EX_ERROR;
    uint64_t now = ac_api_millis();
    if (!now)
        return AC_EX_ERROR;
    if (now >= deadline)
        return AC_EX_TIMEOUT;
    uint64_t wait = deadline - now;
    if (wait > INT_MAX)
        return AC_EX_ERROR;
    struct pollfd p = {fd, POLLIN, 0};
    int result = poll(&p, 1, (int)wait);
    if (result < 0)
        return errno == EINTR ? AC_EX_AGAIN : AC_EX_ERROR;
    now = ac_api_millis();
    if (!now)
        return AC_EX_ERROR;
    if (!result || now >= deadline)
        return AC_EX_TIMEOUT;
    /* A closing peer can leave readable final bytes on the pipe. EOF must
     * be observed with a read, never inferred from a hangup indication. */
    if ((p.revents & (POLLERR | POLLNVAL)) || !(p.revents & (POLLIN | POLLHUP)))
        return AC_EX_ERROR;
    unsigned char local[AC_EXEC_HEADER];
    ssize_t n = read(fd, local, capacity);
    if (n < 0)
        return errno == EAGAIN || errno == EINTR ? AC_EX_AGAIN : AC_EX_ERROR;
    now = ac_api_millis();
    if (!now)
        return AC_EX_ERROR;
    if (now >= deadline)
        return AC_EX_TIMEOUT;
    if (!n)
        return AC_EX_EOF;
    for (size_t i = 0; i < (size_t)n; ++i)
        out[i] = local[i];
    *used = (size_t)n;
    return AC_EX_DATA;
}
