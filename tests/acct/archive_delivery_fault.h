#ifndef WARD_ACCT_ARCHIVE_DELIVERY_FAULT_H
#define WARD_ACCT_ARCHIVE_DELIVERY_FAULT_H

#if defined(ACCT_DELIVERY_REDIRECT) && defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "ward_io.h"
#include <stdio.h>

int archive_delivery_rename(int src, const char *old, int dst, const char *target, unsigned flags);

ward_err_t archive_delivery_write(ward_dir_t dir, ward_leaf_t leaf, const void *data, size_t length,
                                  ward_publish_t options, ward_publish_result_t *result);

#ifdef ACCT_DELIVERY_REDIRECT
#define ward_fs_atomic_write archive_delivery_write
#if defined(__APPLE__)
#define renameatx_np archive_delivery_rename
#elif defined(__linux__)
#define renameat2 archive_delivery_rename
#endif
#endif
#endif
