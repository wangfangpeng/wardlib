#if defined(WARD_ACCT_DOMAIN_H)
#error "Never mix the isolated library and the HOST fixture"
#endif
#if defined(WARD_ACCT_CONTRACT_H) && !defined(WARD_ACCT_H)
#error "Never mix the isolated library and the compile-only contract"
#endif
#ifndef WARD_ACCT_H
#define WARD_ACCT_H
/* Also reject the older private fixture when this header is included first. */
#define WARD_ACCT_CONTRACT_H

#include <stddef.h>
#include <stdint.h>

#if defined(__GNUC__)
#define WARD_ACCT_API __attribute__((visibility("default")))
#else
#define WARD_ACCT_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Isolated workspace preview. Only the trusted executor mints input objects.
 * Callers own output buffers. Use disjoint, stable inputs and outputs.
 * This interface neither installs nor selects the operating system's accounts. */
typedef struct acct_domain acct_domain;
typedef struct acct_actor acct_actor;
typedef struct acct_config acct_config;
typedef struct acct_view acct_view;
typedef struct acct_plan acct_plan;
typedef struct acct_query acct_query;
typedef struct acct_scope acct_scope;
typedef struct acct_intent acct_intent;
typedef struct acct_failure acct_failure;
typedef struct {
    unsigned char bytes[16];
} acct_id;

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

typedef struct {
    const unsigned char *data;
    size_t size;
} acct_secret_span;
typedef enum { ACCT_UNDECIDED, ACCT_MATCH, ACCT_MISMATCH } acct_verdict;
typedef enum { ACCT_PHASE_NONE, ACCT_RESERVED, ACCT_PENDING, ACCT_OLD, ACCT_NEW } acct_phase;
typedef struct acct_result {
    acct_id id;
    uint64_t epoch;
    acct_phase phase;
} acct_result;
typedef struct acct_summary {
    uint64_t epoch;
    size_t accounts, group_rows;
} acct_summary;
typedef struct acct_issues {
    /* Preview exposes at most the first location. Zero line/field means
     * unknown. A truncated check is always a failure. */
    size_t count, line, field;
    unsigned table, code;
    int truncated;
} acct_issues;
typedef struct acct_inventory {
    size_t empty, prohibited, marked, recognized, unsupported, damaged, blocked;
    uint64_t epoch;
    /* Unknown history methods form a subset of unsupported entries. */
    size_t history_rows, history_entries, history_unsupported, history_unknown;
} acct_inventory;
typedef struct acct_event_id {
    acct_id id;
    uint64_t epoch, recipient;
} acct_event_id;
typedef struct acct_event {
    acct_event_id id;
    size_t changes;
    unsigned changed_tables;
} acct_event;

/* A domain, its views and plans are confined to the opening thread and
 * process. Do not re-enter through the monitor. Foreign process/thread or
 * callback attempts cannot release or consume an owner's objects. A close
 * with live children leaves the handle intact. Otherwise drop/close clear it.
 * A retained public snapshot is immutable, not an authorization to write. */
WARD_ACCT_API acct_rc acct_open(const acct_config *cfg, acct_domain **out);
WARD_ACCT_API void acct_close(acct_domain **d);
WARD_ACCT_API acct_rc acct_snapshot(acct_domain *d, const acct_actor *a, const acct_query *q,
                                    acct_view **out);
/* A successful comparison is not an access decision. Input remains caller-owned. */
WARD_ACCT_API acct_rc acct_check_secret(const acct_view *v, acct_secret_span input,
                                        acct_verdict *out);
WARD_ACCT_API acct_rc acct_status(const acct_view *v, acct_summary *out);
/* Read-only aggregate on an initialized, private workspace directory.
 * Borrows fd. No initialization, recovery, identifier issue or table write. */
WARD_ACCT_API acct_rc acct_workspace_status(int fd, acct_summary *out);
/* Inspect views can only recheck their aggregate. The full image is
 * retained and rechecked in administrator and migration views only. */
WARD_ACCT_API acct_rc acct_verify(const acct_view *v, acct_issues *out);
/* Migration inventory only. Success does not approve the migration. */
WARD_ACCT_API acct_rc acct_preflight(acct_domain *d, const acct_actor *a, const acct_view *v,
                                     acct_inventory *out);
WARD_ACCT_API void acct_view_drop(acct_view **v);

/* Persist the issued opaque ID before preparing. An identical retained
 * request can return its original ID, including after a terminal decision.
 * Check the phase by original ID. A timeout, uncertain write or expired
 * receipt never authorizes a retry under a fresh request. */
WARD_ACCT_API acct_rc acct_issue_op(acct_domain *d, const acct_actor *a, const acct_scope *scope,
                                    acct_id *op);
WARD_ACCT_API acct_rc acct_cancel_op(acct_domain *d, const acct_actor *a, const acct_id *op,
                                     acct_result *out);
/* Only a designated synthetic finalizer or directed-clear executor can
 * provide an event. No decision from this call grants access. */
WARD_ACCT_API acct_rc acct_merge_failure(acct_domain *d, const acct_actor *a,
                                         const acct_failure *event, acct_result *out);
WARD_ACCT_API acct_rc acct_lookup(acct_domain *d, const acct_actor *a, const acct_id *op,
                                  acct_result *out);
WARD_ACCT_API acct_rc acct_prepare(acct_domain *d, const acct_actor *a, const acct_view *v,
                                   const acct_intent *in, acct_plan **out);
/* Always consumes *consume within its owner context. Drop or failed prepare does not cancel a
 * reservation. Cancel an unused one explicitly or await its expiration.
 * ACCT_OK describes the call. Only ACCT_NEW proves a committed edit. */
WARD_ACCT_API acct_rc acct_apply(acct_domain *d, const acct_actor *a, acct_plan **consume,
                                 acct_result *out);
WARD_ACCT_API void acct_plan_drop(acct_plan **p);
WARD_ACCT_API acct_rc acct_recover(acct_domain *d, const acct_actor *a, acct_result *out);
WARD_ACCT_API acct_rc acct_verify_storage(acct_domain *d, const acct_actor *a, acct_issues *out);
WARD_ACCT_API acct_rc acct_notify_next(acct_domain *d, const acct_actor *a, acct_event *out);
WARD_ACCT_API acct_rc acct_notify_ack(acct_domain *d, const acct_actor *a, const acct_event_id *id);

#ifdef __cplusplus
}
#endif
#undef WARD_ACCT_API
#endif
