#ifndef WARD_ACCT_STORAGE_H
#define WARD_ACCT_STORAGE_H

#include "ward_io.h"
#include <pthread.h>
#include <signal.h>

/* Nonprivileged, synthetic HOST backend. Only the precreated 0700 child
 * "offline-fixture" of a private 0700 fixture fd is accepted. No path,
 * account data, generic bytes, or system lock are exposed by this interface. */
typedef enum { AC_STORAGE_A, AC_STORAGE_B, AC_STORAGE_COUNT } ac_storage_key;
typedef enum { AC_STORAGE_PRIMARY, AC_STORAGE_COPY } ac_storage_role;
typedef struct {
    uint64_t operation, generation, token;
} ac_storage_value;
typedef struct {
    ac_storage_key key;
    ac_storage_value before, after; /* all-zero before denotes first creation */
} ac_storage_change;

typedef struct {
    ward_dir_t dir;
    int parent, locks[2 + AC_STORAGE_COUNT];
    dev_t device; /* pinned private root, child, lock and image device */
    unsigned keys;
    pid_t pid;
    sigset_t saved_mask;
    int saved_cancel;
} ac_storage_guard;

/* Caller supplies fresh disjoint storage, retained by the owning thread until
 * release. Never copy, reenter, fork with a guard, or close a guard descriptor.
 * Nonblocking order: process, domain, mode, then every selected key by number.
 * Contention returns BUSY. No application or network callbacks while held. */
ward_err_t ac_storage_acquire(int fixture_fd, unsigned keys, ac_storage_guard *out);
int ac_storage_owned(const ac_storage_guard *guard);
/* Recheck the live directory and all selected named locks. Ownership alone
 * is sufficient for release but never for reading or publishing evidence. */
ward_err_t ac_storage_revalidate(const ac_storage_guard *guard, ac_storage_key key);
ward_err_t ac_storage_release(ac_storage_guard *guard);

/* One subordinate, already identified pair of directory descriptors.
 * Never a second writer or an independent account storage capability.
 * Its acquisition and release do not alter the primary signal mask. */
ward_err_t ac_storage_attach(const ac_storage_guard *primary, int parent, int child_fd,
                             ac_storage_guard *peer);
ward_err_t ac_storage_peer_revalidate(const ac_storage_guard *peer);
ward_err_t ac_storage_detach(const ac_storage_guard *primary, ac_storage_guard *peer);
ward_err_t ac_storage_read(const ac_storage_guard *guard, ac_storage_key key,
                           ac_storage_value *out);

/* Recovery evidence only. A mixed generation here cannot authorize a read. */
typedef struct {
    ac_storage_value live[2], staged[2];
} ac_storage_evidence;
ward_err_t ac_storage_observe(const ac_storage_guard *guard, ac_storage_key key,
                              ac_storage_evidence *out);

/* P prepares both names. Only the coordinator can decide whether to call
 * discard before C, or install primary and backup in A after a durable C.
 * A repeated install verifies a matching image and syncs the directory.
 * UNCERTAIN requires evidence review, never fallback to an older copy. */
ward_err_t ac_storage_stage(const ac_storage_guard *guard, const ac_storage_change *change);
ward_err_t ac_storage_discard(const ac_storage_guard *guard, const ac_storage_change *change);
ward_err_t ac_storage_install(const ac_storage_guard *guard, const ac_storage_change *change,
                              ac_storage_role role);
#endif
