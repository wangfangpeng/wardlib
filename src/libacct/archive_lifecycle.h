#ifndef WARD_ACCT_ARCHIVE_LIFECYCLE_H
#define WARD_ACCT_ARCHIVE_LIFECYCLE_H

#include "archive_home.h"

/* Trusted HOST monitor projection only. The owner and UID represent the
 * independently authorized mapping to the pre-existing synthetic tree.
 * The physical owner always remains the non-root fixture owner. Only
 * the first imported tree permits previous==0. */
typedef struct {
    ac_owner owner;
    uint64_t epoch, config, ticket, previous;
    uint64_t source_inode; /* required for first physical import */
    ac_span from, to;
    uint32_t uid;
    int never_bound;
    int cross_volume;  /* explicitly mapped destination on the attached root */
    int parent_absent; /* monitor's explicit negative parent lookup */
} ac_archive_lifecycle_setup;

typedef struct {
    ac_dispatch_result edit;
    int exit_code, warning;
} ac_archive_lifecycle_result;

/* Synthetic fixed slots only. The command may supply a logical path,
 * never a physical directory name. A queued task has NO_EXIT. Inspect
 * and finish using its original number, then authorize a new release. */
acct_rc ac_archive_lifecycle(const ac_dispatch_profile *profile,
                             const ac_archive_lifecycle_setup *setup, const ac_span *argv,
                             size_t argc, uint64_t request, uint64_t until,
                             ac_archive_lifecycle_result *out);
#endif
