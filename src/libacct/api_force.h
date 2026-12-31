#ifndef WARD_ACCT_API_FORCE_H
#define WARD_ACCT_API_FORCE_H
#include "defaults.h"

/* Private monitor policy, copied at open. It is never parsed from argv,
 * the environment or a settings file. A policy change requires a new grant.
 * The reserved bitmap is anchored to 995, even for narrower ranges. */
enum { AC_FORCE_LOW = 995, AC_FORCE_HIGH = 999, AC_FORCE_WIDTH = 5 };
typedef struct {
    uint64_t domain, grant, session, service;
    uint32_t minimum, maximum, reserved, rows, probes;
} ac_force_policy;

/* This projection is a proposal only. UINT64_MAX means automatic allocation.
 * Both the command adapter and the private plan verifier use these rules. */
ac_def_rc ac_force_choose(const ac_force_policy *policy, const ac_defaults *defs,
                          const ac_scratch *index, ac_span name, uint64_t requested, uint64_t *gid,
                          int *unchanged);

#endif
