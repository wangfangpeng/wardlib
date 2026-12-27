#ifndef WARD_ACCT_HOME_H
#define WARD_ACCT_HOME_H

#include "transaction.h"

/* Private, serialized HOST model for ONE isolated, already staged home.
 * No pathname, filesystem operation, system account or capability. All
 * identifiers below are authenticated, non-reusable synthetic references.
 * A zero job, unknown directory state or missing receipt is not proof. */
typedef struct {
    ac_tx_request request;
    ac_tx_id operation;
    ac_owner subject;
    uint64_t epoch, config; /* pre-decision generation and policy */
    uint64_t ticket;        /* durable task and access hold in the account decision */
    uint64_t mount, parent, parent_birth, staging, destination;
    uint64_t inode, birth, seal, entries; /* seal covers template, contents and attributes */
} ac_home_job;

typedef enum {
    AC_HOME_NO_USE,
    AC_HOME_INSPECT,
    AC_HOME_FINISH,
    AC_HOME_RELEASE,
    AC_HOME_RETIRE,
    AC_HOME_COMPENSATE_OLD
} ac_home_use;
typedef struct {
    ac_home_job job;
    ac_home_use use;
    uint64_t grant, session, service, boot;
} ac_home_access;

typedef struct {
    ac_home_access access;
    uint64_t issued, expires;
} ac_home_grant;

typedef enum { AC_HOME_UNVERIFIED, AC_HOME_ABSENT, AC_HOME_DIRECTORY, AC_HOME_OTHER } ac_home_kind;
typedef struct {
    ac_home_kind kind;
    uint64_t mount, parent, parent_birth, name;
    uint64_t inode, birth, seal, entries;
    ac_tx_id created_by;
    ac_owner owner;
} ac_home_node;

typedef enum { AC_HOME_EMPTY, AC_HOME_QUEUED, AC_HOME_IN_FLIGHT, AC_HOME_DONE } ac_home_phase;
typedef struct {
    ac_home_job job;
    ac_home_phase phase;
    ac_tx_outcome account; /* PENDING until the first scheduled attempt */
    uint64_t attempt, completion;
} ac_home_task;

typedef enum { AC_HOME_NONE, AC_HOME_INSTALL, AC_HOME_DISCARD_EMPTY } ac_home_action;
/* UNCERTAIN is empty or (in flight only) an exact attempt with marker 0.
 * A definite result must carry a nonzero durable marker. FAILED is a
 * confirmed install failure requiring compensation, never retry permission.
 * The trusted executor seals exactly one final result per attempt. */
typedef enum {
    AC_HOME_UNCERTAIN,
    AC_HOME_NO_EFFECT,
    AC_HOME_APPLIED,
    AC_HOME_FAILED
} ac_home_delivery;
typedef struct {
    ac_home_delivery outcome;
    ac_home_action action;
    ac_tx_id operation;
    uint64_t ticket, attempt, marker;
} ac_home_proof;

typedef struct {
    ac_home_task task;      /* last independently authenticated persistent slot */
    ac_home_access current; /* live principal, target/tombstone and path binding */
    uint64_t now, hold;     /* monotonic time and durable restriction/reservation */
    ac_tx_result receipt;
    ac_home_node stage, final;
    ac_home_proof proof; /* operation/attempt-specific durable external result */
} ac_home_sample;

typedef enum { AC_HOME_UNAVAILABLE, AC_HOME_IO_OK, AC_HOME_REPLACED, AC_HOME_REVOKED } ac_home_io;
typedef struct {
    void *ctx;
    ac_home_io (*lookup)(void *ctx, ac_tx_id op, ac_home_grant *grant);
    ac_home_io (*read)(void *ctx, ac_tx_id op, ac_home_sample *sample);
    /* Under the trusted coordinator lock, compare the full sample again
     * including both directory slots, operation and unexpired authorization.
     * Publish ONLY the next task. IO_OK includes the persistence barrier.
     * UNAVAILABLE can include a lost reply after a successful write. */
    ac_home_io (*save)(void *ctx, const ac_home_sample *expected, const ac_home_task *next);
} ac_home_store;

typedef enum {
    AC_HOME_OK,
    AC_HOME_INVALID,
    AC_HOME_DENIED,
    AC_HOME_CHANGED,
    AC_HOME_UNKNOWN,
    AC_HOME_REVIEW,
    AC_HOME_LIMIT
} ac_home_rc;
typedef struct {
    ac_tx_outcome account;
    ac_home_action action; /* synthetic event once, never a filesystem permit */
    uint64_t attempt;
    int pending, restricted;
} ac_home_report;

/* For the private staging adapter, after a successful grant lookup only.
 * Reject stale authority before checking independent journal or tree state.
 * Match a complete initial or post-action layout. This does not authenticate
 * the external result or advance the task. */
ac_home_io ac_home_check_sample(const ac_home_sample *s, const ac_home_grant *g);

/* Read-only query path. Validation of the external receipt, the local
 * journal and the physical image are separate requirements. The returned
 * projection is internal and is not an account decision or an exit status. */
typedef enum {
    AC_HOME_UNRESOLVED,
    AC_HOME_WAITING,
    AC_HOME_COMPLETE,
    AC_HOME_COMPENSATE,
    AC_HOME_RELEASED
} ac_home_progress;
ac_home_rc ac_home_inspection_sample(const ac_home_store *store, ac_tx_id op,
                                     ac_home_sample *sample, ac_home_progress *progress);

/* Only the trusted HOST monitor supplies this store. The operation ID is
 * the only request input. No side effects outside the supplied memory.
 * Report action NONE on every error. Uncertain results require a new read,
 * never a blind replay. Completion does not release a committed account:
 * lifting the restriction requires a different authorized transaction.
 * An EMPTY account result discloses no status and must not be treated as
 * evidence that the operation or its pending work is finished. */
ac_home_rc ac_home_step(const ac_home_store *store, ac_tx_id op, ac_home_report *out);

#endif
