#ifndef WARD_ACCT_ARCHIVE_RETIRE_H
#define WARD_ACCT_ARCHIVE_RETIRE_H

#include "archive_home.h"

/* HOST-only, separate maintenance authority. The supplied original must
 * have a confirmed removal, independent APPLIED proof and matching release.
 * Counts include the sealed root. ACCT_RECOVERY never implies completion. */
typedef struct {
    size_t removed;
    int isolated, complete, repeated;
} ac_archive_retire_result;

acct_rc acct_archive_home_retire(acct_domain *d, acct_id original, acct_id release,
                                 const ac_archive_home_access *access,
                                 ac_archive_retire_result *out);

/* Check reuse under the domain lock after observing an empty quarantine. */
int ac_archive_quarantine_free(acct_domain *d);
#endif
