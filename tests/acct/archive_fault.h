#ifndef WARD_ACCT_ARCHIVE_FAULT_H
#define WARD_ACCT_ARCHIVE_FAULT_H

#include "journal_io.h"
#include <stdlib.h>
#include <unistd.h>

ac_tx_rc archive_checkpoint_stop(ac_checkpoint_file file, const unsigned char *frame, size_t size,
                                 uint64_t sequence, ac_tx_step step);
int archive_sync(int fd);
int archive_close_file(int fd);
int archive_stat(int fd, const char *path, struct stat *out, int flags);
ac_tx_rc archive_load(ac_checkpoint_file file, unsigned char *bytes, size_t size);
ward_err_t archive_validate(const ac_storage_guard *guard, ac_storage_key key);
void *archive_malloc(size_t size);
void *archive_calloc(size_t n, size_t size);
ward_err_t archive_read(ward_dir_t dir, ward_leaf_t leaf, size_t limit, ward_blob_t *out);
ward_err_t archive_publish(ward_dir_t dir, ward_leaf_t leaf, const void *data, size_t size,
                           ward_publish_t options, ward_publish_result_t *result);

#ifdef ACCT_ARCHIVE_REDIRECT
#define ac_checkpoint_save archive_checkpoint_stop
#define fsync archive_sync
#define close archive_close_file
#define fstatat archive_stat
#define ac_checkpoint_load archive_load
#define ac_storage_revalidate archive_validate
#define ward_fs_read_file archive_read
#define ward_fs_atomic_write archive_publish
#define malloc archive_malloc
#define calloc archive_calloc
#endif
#endif
