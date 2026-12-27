#ifndef WARD_ACCT_DOMAIN_STATE_H
#define WARD_ACCT_DOMAIN_STATE_H

#include "domain_internal.h"
#include <pthread.h>
#include <sys/types.h>

/* Only domain.c and its trusted HOST storage backend may inspect these
 * private types. A backend must not publish a domain before recovery. */
typedef struct {
    acct_execution issuer;
    acct_event event;
    acct_audit_record audit;
    int prepared, unchanged;
} operation;

struct acct_domain {
    pthread_mutex_t mutex;
    pid_t process;
    acct_config cfg;
    ac_tx_state tx;
    ac_tx_store store;
    operation ops[AC_TX_SLOTS];
    ac_image *current, *previous, *staged;
    ac_id_map checkpoint;
    const acct_execution *issuing;
    size_t unchanged_slot; /* 1-based, valid only during group cancellation */
    struct acct_archive *archive;
    ac_failure_handler failure;
    acct_rc (*capture_failures)(const acct_domain *d, ac_fail_state states[AC_ROWS]);
    unsigned (*project)(acct_domain *d, const ac_image *candidate);
    int (*check)(acct_domain *d);
    ac_tx_rc (*save)(acct_domain *d, ac_tx_step step, const ac_tx_state *next);
    acct_rc (*detach)(acct_domain *d);
};

/* The archive adapter stages only a disposable failure candidate. On
 * success, the domain reserves and commits while still under the same lock.
 * A repeated or read-only visit must leave write clear. */
typedef struct {
    uint64_t request, until;
    int write;
    acct_id id;
} ac_failure_effect;
acct_rc acct_domain_visit(acct_domain *d, const acct_view *v, ac_span name, void *ctx,
                          acct_subject_visit visit, ac_failure_effect *effect);

/* Allocate an empty, unexposed domain for initialization or trusted restore. */
acct_rc acct_domain_new(const acct_config *cfg, acct_domain **out);
acct_rc acct_domain_authorize(acct_domain *d);

#endif
