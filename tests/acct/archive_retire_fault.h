#ifndef WARD_ACCT_ARCHIVE_RETIRE_FAULT_H
#define WARD_ACCT_ARCHIVE_RETIRE_FAULT_H

#if defined(ACCT_RETIRE_REDIRECT) && defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "ward_io.h"
#include <stdio.h>
#include <unistd.h>

int archive_retire_unlink(int dir, const char *name, int flags);

int archive_retire_rename(int src, const char *old, int dst, const char *target, unsigned flags);

ward_err_t archive_retire_write(ward_dir_t dir, ward_leaf_t leaf, const void *data, size_t length,
                                ward_publish_t options, ward_publish_result_t *result);

#ifdef ACCT_RETIRE_REDIRECT
#define unlinkat archive_retire_unlink
#define ward_fs_atomic_write archive_retire_write
#if defined(__APPLE__)
#define renameatx_np archive_retire_rename
#elif defined(__linux__)
#define renameat2 archive_retire_rename
#endif
#endif
#endif
