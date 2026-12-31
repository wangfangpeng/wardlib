#ifndef WARD_ACCT_API_POLICY_H
#define WARD_ACCT_API_POLICY_H

#include "api_internal.h"
#include "policy.h"

/* Explicit synthetic categories supplied by a trusted monitor. No UID-range
 * defaults in the library. A profile never confers any write or login right. */
typedef enum { AC_API_NO_CLASS, AC_API_ROOT, AC_API_SYSTEM, AC_API_REGULAR } ac_api_class;
struct ac_api_profile {
    ac_owner owner;
    uint64_t config;
    ac_api_class category;
};
typedef struct {
    uint64_t epoch;
    int64_t today;
    ac_api_class category;
    ac_age age;
    ac_life life;
    ac_fail_view failures;
} ac_api_life;

/* ACCT_ADMIN with no write mask, read-only snapshot, pinned profile and clock.
 * No operation is issued. The result reports state at the sampled instant. */
acct_rc ac_api_lifecycle(acct_domain *d, const acct_actor *a, const acct_view *v, ac_span name,
                         ac_api_life *out);

#endif
