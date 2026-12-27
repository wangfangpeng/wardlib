#ifndef WARD_ACCT_HOME_STAGE_FAULT_H
#define WARD_ACCT_HOME_STAGE_FAULT_H

#include "ward_io.h"
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

/* Only the separately compiled home_stage.c test object is redirected.
 * Fixture setup, observation, cleanup and the storage guard use native I/O. */
ssize_t test_stage_write(int fd, const void *data, size_t size);
int test_stage_sync(int fd);
int test_stage_mkdir(int fd, const char *name, mode_t mode);
int test_stage_mode(int fd, mode_t mode);
int test_stage_close(int fd);

DIR *test_stage_opendir(int fd);
struct dirent *test_stage_readdir(DIR *stream);
int test_stage_closedir(DIR *stream);

ward_err_t test_stage_read(ward_dir_t dir, ward_leaf_t name, size_t limit, ward_blob_t *out);

#ifdef ACCT_STAGE_REDIRECT
#define ward_fs_read_file test_stage_read
#define fdopendir test_stage_opendir
#define readdir test_stage_readdir
#define closedir test_stage_closedir
#define write test_stage_write
#define fsync test_stage_sync
#define mkdirat test_stage_mkdir
#define fchmod test_stage_mode
#define close test_stage_close
#endif

#endif
