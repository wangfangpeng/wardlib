/* C99 public consumer. Run from an initialized synthetic workspace.
 * No private headers, domain configuration, table parsing or account names. */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <ward/acct.h>

#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <unistd.h>

int main(void)
{
    int fd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return 1;
    acct_summary s;
    acct_rc rc = acct_workspace_status(fd, &s);
    if (close(fd) || rc != ACCT_OK) {
        fputs("No stable workspace summary available.\n", stderr);
        return 1;
    }
    return printf("epoch=%" PRIu64 " accounts=%zu group_rows=%zu\n", s.epoch, s.accounts,
                  s.group_rows) < 0 ||
           fflush(stdout) != 0;
}
