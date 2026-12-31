#include "api_path.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int ac_api_workspace(const char *path)
{
    const int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    if (!path || !*path || getuid() != geteuid() || getgid() != getegid())
        return -1;
    char *copy = strdup(path);
    if (!copy)
        return -1;
    int fd = open(path[0] == '/' ? "/" : ".", flags);
    char *part = copy;
    while (fd >= 0 && *part) {
        char *next = strchr(part, '/');
        if (next)
            *next++ = '\0';
        if (*part && strcmp(part, ".")) {
            int child = !strcmp(part, "..") ? -1 : openat(fd, part, flags);
            close(fd);
            fd = child;
        }
        if (!next)
            break;
        part = next;
    }
    free(copy);
    struct stat st;
    if (fd >= 0 && (fstat(fd, &st) || st.st_uid != geteuid() || (st.st_mode & 07777) != 0700)) {
        close(fd);
        return -1;
    }
    return fd;
}
