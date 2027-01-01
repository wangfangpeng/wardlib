#ifndef WARD_ACCT_API_FAILURE_H
#define WARD_ACCT_API_FAILURE_H

#include "api_store.h"

enum { AC_API_FAIL_CAP = 64, AC_API_FAIL_BYTES = 204800 };
typedef struct {
    ac_fail_ticket ticket;
    uint64_t grant, session, request, until, keep_until;
    acct_phase phase;
    ac_fail_outcome outcome;
    uint8_t persistent;
} ac_api_fail_receipt;

typedef struct {
    ac_fail_state rows[AC_ROWS];
    ac_api_fail_receipt receipts[AC_API_FAIL_CAP];
    uint64_t serial;
} ac_api_fail_book;

acct_rc ac_api_fail_encode(const ac_api_fail_book *book, unsigned char *bytes, size_t capacity,
                           size_t *length);
acct_rc ac_api_fail_decode(ac_api_fail_book *book, const unsigned char *bytes, size_t length,
                           const ac_id_map *map);
acct_rc ac_api_fail_project(ac_api_fail_book *book, const ac_id_map *before,
                            const ac_id_map *after);

typedef enum {
    AFAIL_QUERY,
    AFAIL_RESERVE,
    AFAIL_APPLY,
    AFAIL_LOOKUP,
    AFAIL_CANCEL,
    AFAIL_CHECKPOINT,
    AFAIL_LIST,
    AFAIL_RESET_ALL
} ac_api_fail_action;
typedef struct {
    ac_api_fail_action action;
    int settled_empty;
    const struct ac_api_fail_settings *settings;
    ac_span name;
    uint64_t request, until, expected_epoch;
    acct_failure event;
    acct_result result;
    ac_fail_view view;
    ac_api_fail_report *report;
} ac_api_fail_call;
acct_rc ac_api_fail_run(ac_api_store *store, const acct_actor *actor, const ac_fail_policy *policy,
                        ac_fail_time now, ac_api_fail_call *call);

#endif
