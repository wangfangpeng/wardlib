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
    uint64_t ticket, attempt, completion; /* home reference in the account decision */
    ac_transfer_source source;
    int prepared, unchanged, selected;
} operation;

/* Retained confirmations survive ordinary slot recycling. */
enum { AC_HOME_HISTORY = 8 };
typedef struct {
    acct_id original, id;
    ac_owner owner;
    uint64_t ticket, completion, epoch;
    uint64_t actor, session, service;
    ac_transfer transfer;
} ac_release_record;

/* Unpublished candidate identities are provisional. No reference here may
 * be used to identify a real account or to authorize a future transaction. */
enum { AC_OLD_LIMIT = 3 };
typedef enum { AC_OLD_TEMP = 1, AC_OLD_QUEUED, AC_OLD_MUTATING, AC_OLD_DONE } ac_old_phase;
typedef struct {
    acct_id original;
    ac_owner owner;
    uint64_t actor, epoch, ticket, config, device, parent, inode, location, entries, clock;
    ac_old_phase phase;
} ac_old_record;

/* Stack-scoped execution on the archive owner's thread. Recheck the
 * monitor projection and both roots on entry and immediately before C.
 * Delivery temporarily permits only this operation's receipt APIs. */
typedef struct {
    void *context;
    acct_rc (*verify)(void *context, acct_domain *d, const acct_execution *who);
    acct_execution issuer;
    uint64_t request, until, day;
    int delivering;
} ac_domain_selection;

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
    const ac_creation_hook *creation;
    const ac_domain_selection *selection;
    ac_release_record released;
    ac_release_record prior[AC_HOME_HISTORY - 1];
    size_t retired;
    uint64_t retire_mask; /* permanent bit per started, released quarantine */
    size_t old_count;
    ac_old_record old[AC_OLD_LIMIT];
    const ac_release_record *releasing;
    size_t unchanged_slot; /* 1-based, valid only during group cancellation */
    struct acct_archive *archive;
    ac_failure_handler failure;
    acct_rc (*capture_failures)(const acct_domain *d, ac_fail_state states[AC_ROWS]);
    unsigned (*project)(acct_domain *d, const ac_image *candidate);
    int (*check)(acct_domain *d);
    ac_tx_rc (*save)(acct_domain *d, ac_tx_step step, const ac_tx_state *next);
    acct_rc (*detach)(acct_domain *d);
};

/* Serialized HOST maintenance on a fully recovered domain. */
typedef acct_rc (*acct_maintenance)(acct_domain *d, acct_execution *who, void *context);
acct_rc acct_locked(acct_domain *d, void *context, acct_maintenance run);
acct_rc acct_refresh(acct_domain *d, acct_execution *who, acct_deadline limits);
int acct_held(const acct_domain *d);
size_t acct_releases(const acct_domain *d);
const ac_release_record *acct_released(const acct_domain *d, size_t index);
const ac_release_record *acct_by_ticket(const acct_domain *d, uint64_t ticket);
acct_rc acct_commit_release(acct_domain *d, acct_execution *who, ac_release_record *release,
                            const ac_creation_hook *hook, uint64_t until, ac_tx_result *receipt);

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

/* Private marker operations never grant an ordinary write snapshot.
 * Both helpers run exclusively under acct_locked after authorization. */
static inline int acct_import_scope(uint64_t scope)
{
    return scope >= ACCT_IMPORT_USERADD && scope <= ACCT_IMPORT_CHPASSWD;
}
static inline int acct_marker_scope(uint64_t scope)
{
    return scope >= ACCT_USER_LOCK && scope <= ACCT_IMPORT_CHPASSWD;
}
static inline int acct_group_marker(uint64_t scope)
{
    return scope == ACCT_GROUP_CLEAR || scope == ACCT_GROUP_RESTRICT ||
           scope == ACCT_IMPORT_GROUPADD || scope == ACCT_IMPORT_GROUPMOD;
}
static inline acct_audit_kind acct_marker_audit(uint64_t scope)
{
    switch (scope) {
    case ACCT_USER_LOCK:
        return ACCT_AUDIT_USER_LOCK;
    case ACCT_USER_UNLOCK:
        return ACCT_AUDIT_USER_UNLOCK;
    case ACCT_GROUP_CLEAR:
        return ACCT_AUDIT_GROUP_CLEAR;
    case ACCT_GROUP_RESTRICT:
        return ACCT_AUDIT_GROUP_RESTRICT;
    case ACCT_IMPORT_USERADD:
        return ACCT_AUDIT_IMPORT_USERADD;
    case ACCT_IMPORT_USERMOD:
        return ACCT_AUDIT_IMPORT_USERMOD;
    case ACCT_IMPORT_GROUPADD:
        return ACCT_AUDIT_IMPORT_GROUPADD;
    case ACCT_IMPORT_GROUPMOD:
        return ACCT_AUDIT_IMPORT_GROUPMOD;
    case ACCT_IMPORT_CHPASSWD:
        return ACCT_AUDIT_IMPORT_CHPASSWD;
    default:
        return ACCT_AUDIT_NONE;
    }
}
/* Only a password import can include an existing history. Creation also
 * installs the corresponding public row and an empty user history. */
static inline int acct_marker_shape(uint64_t scope, unsigned fields, size_t count,
                                    size_t exceptions)
{
    const unsigned history = 1u << AC_TABLES, shadow = 1u << AC_SHADOW, gshadow = 1u << AC_GSHADOW;
    if (!count || count > ACCT_BATCH_MAX || exceptions > count ||
        (count != 1 && scope != ACCT_IMPORT_CHPASSWD))
        return 0;
    switch (scope) {
    case ACCT_IMPORT_USERADD:
        return !exceptions && fields == ((1u << AC_PASSWD) | shadow | history);
    case ACCT_IMPORT_GROUPADD:
        return !exceptions && fields == ((1u << AC_GROUP) | gshadow);
    case ACCT_IMPORT_USERMOD:
    case ACCT_IMPORT_CHPASSWD:
        return fields == shadow || (exceptions && fields == (shadow | history));
    case ACCT_IMPORT_GROUPMOD:
        return !exceptions && fields == gshadow;
    default:
        return !exceptions && fields == (acct_group_marker(scope) ? gshadow : shadow);
    }
}
acct_rc acct_reserve_marker(acct_domain *d, const acct_execution *who, uint64_t request,
                            acct_scope scope, uint64_t until, acct_id *out);
acct_rc acct_commit_marker(acct_domain *d, const acct_execution *who, acct_id id, uint64_t epoch,
                           ac_image **candidate, size_t changes, size_t exceptions,
                           ac_tx_result *out);

acct_rc acct_check_age(const ac_image *image, ac_span name);

/* Allocate an empty, unexposed domain for initialization or trusted restore. */
acct_rc acct_domain_new(const acct_config *cfg, acct_domain **out);
acct_rc acct_domain_authorize(acct_domain *d);

#endif
