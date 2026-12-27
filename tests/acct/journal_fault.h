#ifndef WARD_ACCT_JOURNAL_FAULT_H
#define WARD_ACCT_JOURNAL_FAULT_H

#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>

ssize_t journal_pread(int fd, void *buf, size_t size, off_t offset);
ssize_t journal_pwrite(int fd, const void *buf, size_t size, off_t offset);
int journal_fsync(int fd);
int journal_fstat(int fd, struct stat *out);
int journal_statat(int fd, const char *path, struct stat *out, int flags);

#ifdef ACCT_JOURNAL_REDIRECT
#define pread journal_pread
#define pwrite journal_pwrite
#define fsync journal_fsync
#define fstat journal_fstat
#define fstatat journal_statat
#endif

#endif
