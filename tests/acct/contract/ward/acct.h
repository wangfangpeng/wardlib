#if defined(WARD_ACCT_H)
#error "Never mix the isolated library and the compile-only contract"
#endif
#if defined(WARD_ACCT_DOMAIN_H)
#error "Private domain fixtures and the candidate interface are distinct"
#endif
#ifndef WARD_ACCT_CONTRACT_H
#define WARD_ACCT_CONTRACT_H

/* Compile-only design candidate. No definitions, link target or installation.
 * Never link against the incompatible in-process fixture declarations. */
#include <stddef.h>
#include <stdint.h>

typedef struct acct_domain acct_domain;
typedef struct acct_actor acct_actor;
typedef struct acct_config acct_config;
typedef struct acct_view acct_view;
typedef struct acct_plan acct_plan;
typedef struct acct_query acct_query;
typedef struct acct_scope acct_scope;
typedef struct acct_intent acct_intent;
typedef struct acct_failure acct_failure;
typedef struct acct_summary acct_summary;
typedef struct acct_issues acct_issues;
typedef struct acct_inventory acct_inventory;
typedef struct acct_event acct_event;
typedef struct acct_event_id acct_event_id;
typedef struct acct_result acct_result;
typedef struct {
    unsigned char bytes[16];
} acct_id;
typedef struct {
    const unsigned char *data;
    size_t size;
} acct_secret_span;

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
typedef enum { ACCT_UNDECIDED, ACCT_MATCH, ACCT_MISMATCH } acct_verdict;

acct_rc acct_open(const acct_config *cfg, acct_domain **out);
acct_rc acct_issue_op(acct_domain *d, const acct_actor *a, const acct_scope *scope, acct_id *op);
acct_rc acct_cancel_op(acct_domain *d, const acct_actor *a, const acct_id *op, acct_result *out);
acct_rc acct_merge_failure(acct_domain *d, const acct_actor *a, const acct_failure *event,
                           acct_result *out);
acct_rc acct_snapshot(acct_domain *d, const acct_actor *a, const acct_query *q, acct_view **out);
acct_rc acct_status(const acct_view *v, acct_summary *out);
acct_rc acct_check_secret(const acct_view *v, acct_secret_span input, acct_verdict *out);
acct_rc acct_prepare(acct_domain *d, const acct_actor *a, const acct_view *v, const acct_intent *in,
                     acct_plan **out);
acct_rc acct_apply(acct_domain *d, const acct_actor *a, acct_plan **consume, acct_result *out);
acct_rc acct_lookup(acct_domain *d, const acct_actor *a, const acct_id *op, acct_result *out);
acct_rc acct_verify(const acct_view *v, acct_issues *out);
acct_rc acct_preflight(acct_domain *d, const acct_actor *a, const acct_view *v,
                       acct_inventory *out);
acct_rc acct_recover(acct_domain *d, const acct_actor *a, acct_result *out);
acct_rc acct_verify_storage(acct_domain *d, const acct_actor *a, acct_issues *out);
acct_rc acct_notify_next(acct_domain *d, const acct_actor *a, acct_event *out);
acct_rc acct_notify_ack(acct_domain *d, const acct_actor *a, const acct_event_id *id);
void acct_plan_drop(acct_plan **p);
void acct_view_drop(acct_view **v);
void acct_close(acct_domain **d);

#endif
