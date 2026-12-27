#ifndef WARD_ACCT_ARCHIVE_RELEASE_H
#define WARD_ACCT_ARCHIVE_RELEASE_H

#include "archive_home.h"
#include "domain_state.h"

/* Internal bridge, called only while the archive and domain locks are held.
 * Uses the independent DONE, result and tree checks, never dispatches. */
int ac_archive_done(acct_domain *d, acct_execution *who, acct_id original,
                    const ac_archive_home_access *access, ac_home_job *job, uint64_t *completion);
int ac_home_same_id(acct_id x, acct_id y);
int ac_home_authority(const ac_archive_home_access *access, acct_id id, const acct_execution *who,
                      ac_home_use use);

#endif
