#if defined(WARD_ACCT_CONTRACT_H)
#error "Never include a candidate ABI and HOST fixture declarations together"
#endif
#ifndef WARD_ACCT_DOMAIN_H
#define WARD_ACCT_DOMAIN_H

#include "image.h"
#include "transaction.h"

/* Private C interface for the isolated, in-process execution backend. No file
 * paths, exports or wire ABI. Only the trusted executor constructs a config.
 * The executor provides fresh, unique domains, grants and monotone time.
 * All views, plans and calls must finish before closing a domain. Issued IDs
 * are scoped to one domain. Sequences of changes apply in caller order as a
 * single transaction. A failed preparation consumes the preparation attempt.
 * A read-only snapshot contains only public summary fields. */
typedef enum {
    ACCT_OK,
    ACCT_INVALID,
    ACCT_LIMIT,
    ACCT_FORMAT,
    ACCT_NOT_FOUND,
    ACCT_DENIED,
    ACCT_UNSUPPORTED,
    ACCT_CONFLICT,
    ACCT_BUSY,
    ACCT_IO,
    ACCT_RECOVERY,
    ACCT_UNKNOWN
} acct_rc;

typedef struct acct_domain acct_domain;
typedef struct acct_view acct_view;
typedef struct acct_plan acct_plan;

enum { ACCT_BATCH_MAX = 16 };
typedef enum {
    ACCT_SCOPE_NONE,
    ACCT_ACCOUNTS,
    ACCT_GROUPS,
    ACCT_MIXED,
    ACCT_FAILURES,
    ACCT_HOME_RELEASE,
    ACCT_USER_LOCK,
    ACCT_USER_UNLOCK,
    ACCT_GROUP_CLEAR,
    ACCT_GROUP_RESTRICT,
    ACCT_IMPORT_USERADD,
    ACCT_IMPORT_USERMOD,
    ACCT_IMPORT_GROUPADD,
    ACCT_IMPORT_GROUPMOD,
    ACCT_IMPORT_CHPASSWD,
    ACCT_SCOPE_END
} acct_scope;
typedef enum { ACCT_INSPECT = 1, ACCT_ADMIN, ACCT_DELIVER, ACCT_MIGRATE } acct_role;
typedef struct {
    /* grant uniquely identifies a verified principal + session + rights.
     * The monitor must replace it on any authorization or identity change. */
    uint64_t grant, session, service, now, expires;
    uint32_t real_uid, effective_uid, real_gid, effective_gid;
    acct_role role;
    uint64_t recipient;
} acct_execution;

/* Monitor is trusted, local, nonblocking, reentrant across domains, and must
 * never call back into the domain. No caller-controlled authorization flags. */
typedef struct {
    ac_domain key;
    void *context;
    acct_rc (*current)(void *context, acct_execution *out);
    uint64_t retention, recipients;
    int gshadow, split;
} acct_config;

typedef struct {
    ac_domain key;
    ac_tx_id number;
    uint64_t request;
    acct_scope scope;
} acct_id;

typedef struct {
    uint64_t epoch;
    size_t accounts, group_rows;
} acct_summary;

enum {
    ACCT_FAILURE_BIT = 1u << (AC_TABLES + 1),
    ACCT_HOME_BIT = 1u << (AC_TABLES + 2),
    ACCT_HOME_SHIFT = AC_TABLES + 3
};
typedef struct {
    ac_domain key;
    uint64_t epoch, operation, recipient;
    unsigned changed_tables; /* table bits 0..3, history bit 4, failure bit 5, home bit 6, transfer
                                bits 7..8 */
    size_t changes;
} acct_event;

typedef enum {
    ACCT_AUDIT_NONE,
    ACCT_AUDIT_EDIT,
    ACCT_AUDIT_ADMIN_NO_OLD,
    ACCT_AUDIT_FAILURE,
    ACCT_AUDIT_HOME_RELEASE,
    ACCT_AUDIT_USER_LOCK,
    ACCT_AUDIT_USER_UNLOCK,
    ACCT_AUDIT_GROUP_CLEAR,
    ACCT_AUDIT_GROUP_RESTRICT,
    ACCT_AUDIT_IMPORT_USERADD,
    ACCT_AUDIT_IMPORT_USERMOD,
    ACCT_AUDIT_IMPORT_GROUPADD,
    ACCT_AUDIT_IMPORT_GROUPMOD,
    ACCT_AUDIT_IMPORT_CHPASSWD
} acct_audit_kind;
typedef struct {
    uint64_t epoch, operation;
    size_t changes, old_skipped;
    size_t unverified, exceptions; /* imported rows and approved history exceptions */
    acct_audit_kind kind;
} acct_audit_record;

/* Redacted, retained with the issuer-bound committed receipt. */
acct_rc acct_audit_lookup(acct_domain *d, acct_id id, acct_audit_record *out);
acct_rc acct_open(const acct_config *cfg, const ac_span files[AC_TABLES], acct_domain **out);
void acct_close(acct_domain **domain);
acct_rc acct_issue_op(acct_domain *d, uint64_t request, acct_scope scope, uint64_t until,
                      acct_id *out);
acct_rc acct_cancel_op(acct_domain *d, acct_id id, ac_tx_result *out);
acct_rc acct_lookup(acct_domain *d, acct_id id, ac_tx_result *out);
acct_rc acct_snapshot(acct_domain *d, const acct_id *id, acct_view **out);
acct_rc acct_status(const acct_view *v, acct_summary *out);
acct_rc acct_find(const acct_view *v, ac_span name, uint32_t *uid, uint32_t *primary);
acct_rc acct_verify(const acct_view *v);
acct_rc acct_admin_check(const acct_view *v);
/* UTC days in shadow column order (3..8), -1 denotes an unset value. */
acct_rc acct_age_summary(const acct_view *v, ac_span name, int64_t days[6]);
void acct_view_drop(acct_view **view);
acct_rc acct_prepare(acct_domain *d, const acct_view *v, const ac_change *batch, size_t count,
                     acct_plan **out);
/* Apply consumes a plan even for invalid arguments. Query the original ID after
 * an uncertain outcome. Never reuse an operation number for another request. */
acct_rc acct_apply(acct_domain *d, acct_plan **plan, ac_tx_result *out);
void acct_plan_drop(acct_plan **plan);
acct_rc acct_notify_next(acct_domain *d, acct_event *out);
acct_rc acct_notify_ack(acct_domain *d, const acct_event *event);
acct_rc acct_recover(acct_domain *d);

#endif
