#ifndef WARD_ACCT_STORAGE_FAULT_H
#define WARD_ACCT_STORAGE_FAULT_H

#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

/* Private declarations used by the isolated fault-test object only. */
int test_store_fstat(int fd, struct stat *out);
int test_store_statat(int fd, const char *path, struct stat *out, int flags);
int test_store_lock(int fd, int cmd, struct flock *lock);
int test_store_sync(int fd);
int test_store_close(int fd);
int test_store_rename(int from, const char *old_name, int to, const char *new_name);
int test_store_unlink(int fd, const char *name, int flags);
int test_store_empty(sigset_t *set);
int test_store_add(sigset_t *set, int number);
int test_store_mask(int how, const sigset_t *set, sigset_t *old);
int test_store_cancel(int state, int *old);
int test_store_unlock(pthread_mutex_t *mutex);

#ifdef ACCT_STORAGE_REDIRECT
#define fstat test_store_fstat
#define fstatat test_store_statat
#define fcntl test_store_lock
#define fsync test_store_sync
#define close test_store_close
#define renameat test_store_rename
#define unlinkat test_store_unlink
#undef sigemptyset
#undef sigaddset
#define sigemptyset test_store_empty
#define sigaddset test_store_add
#define pthread_sigmask test_store_mask
#define pthread_setcancelstate test_store_cancel
#define pthread_mutex_unlock test_store_unlock
#endif

#endif
