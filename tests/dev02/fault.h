#ifndef DEV02_FAULT_H
#define DEV02_FAULT_H

#include "io_internal.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int fault_openat(int fd, const char *name, int flags, ...);
int fault_stat(int fd, struct stat *st);
ward_err_t fault_wipe(void *data, size_t size);
off_t fault_seek(int fd, off_t offset, int whence);
ssize_t fault_read(int fd, void *data, size_t length);
ssize_t fault_write(int fd, const void *data, size_t length);
int fault_close(int fd);
int fault_sync(int fd);
int fault_rename(int olddir, const char *oldname, int newdir, const char *newname);
int fault_unlink(int fd, const char *name, int flags);
int fault_chown(int fd, uid_t uid, gid_t gid);
int fault_chmod(int fd, mode_t mode);
void *fault_malloc(size_t length);
void *fault_realloc(void *data, size_t length);
int fault_dirfd(DIR *dir);
DIR *fault_fdopendir(int fd);
struct dirent *fault_readdir(DIR *dir);
int fault_closedir(DIR *dir);

#ifdef DEV02_REDIRECT
#define openat fault_openat
#define fstat fault_stat
#define lseek fault_seek
#define read fault_read
#define write fault_write
#define close fault_close
#define fsync fault_sync
#define renameat fault_rename
#define unlinkat fault_unlink
#define fchown fault_chown
#define fchmod fault_chmod
#define malloc fault_malloc
#define realloc fault_realloc
#undef dirfd
#define dirfd fault_dirfd
#define fdopendir fault_fdopendir
#define readdir fault_readdir
#define closedir fault_closedir
#endif

#endif
