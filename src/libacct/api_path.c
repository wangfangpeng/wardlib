#include "api_path.h"

#include <fcntl.h>
#include <errno.h>
#include <ward/acct.h>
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

/* No path supplied by argv is opened as a prefix. These two literal children
 * must be private directories on the same device. The inner workspace must
 * also pass the normal attachment and marker checks in acct_open. */
int ac_api_prefix(int outer, int *missing)
{
    const int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW;
    static const char *const parts[] = {"image", "etc"};
    struct stat root, st;
    acct_summary summary;
    *missing = 0;
    if (fstat(outer, &root) || acct_workspace_status(outer, &summary) != ACCT_OK)
        return -1;
    int parent = outer;
    for (size_t i = 0; i < sizeof(parts) / sizeof(parts[0]); ++i) {
        int fd = openat(parent, parts[i], flags);
        if (fd < 0)
            *missing = errno == ENOENT;
        int ok = fd >= 0 && !fstat(fd, &st) && st.st_dev == root.st_dev &&
                 st.st_ino != root.st_ino && st.st_uid == geteuid() &&
                 (st.st_mode & 07777) == 0700 && st.st_nlink;
        if (parent != outer && close(parent))
            ok = 0;
        if (!ok) {
            if (fd >= 0)
                close(fd);
            return -1;
        }
        parent = fd;
    }
    return parent;
}
