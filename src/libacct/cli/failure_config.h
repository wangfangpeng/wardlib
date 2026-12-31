#ifndef WARD_CLI_FAILURE_CONFIG_H
#define WARD_CLI_FAILURE_CONFIG_H
#include "api_internal.h"
#include <time.h>

/* Fixed principal for the owner of an initialized, private HOST workspace.
 * No credential exchange, delegated identity or system account operations. */
static inline acct_rc cli_current(void *context, acct_actor *out)
{
    const acct_actor *actor = context;
    time_t now = time(NULL);
    if (now <= 0 || (uint64_t)now < actor->now || (uint64_t)now >= actor->expires)
        return ACCT_DENIED;
    *out = *actor;
    out->now = (uint64_t)now;
    return ACCT_OK;
}

/* Single synthetic HOST boot. No device clock or B4 decision is inferred. */
static inline acct_rc cli_failure_clock(void *context, ac_fail_time *out)
{
    acct_actor actor;
    acct_rc rc = cli_current(context, &actor);
    if (rc != ACCT_OK)
        return rc;
    *out =
        (ac_fail_time){.boot = 1, .mono = actor.now, .wall = actor.now, .quality = AC_TIME_TRUSTED};
    return ACCT_OK;
}

static inline void cli_failure_config(acct_config *cfg)
{
    cfg->failure_policy = (ac_fail_policy){.deny = 5,
                                           .persistent = 1,
                                           .interval = 900,
                                           .duration = 300,
                                           .max_boots = 3,
                                           .max_wait = 600,
                                           .tolerance = 5};
    cfg->clock = cli_failure_clock;
}
#endif
