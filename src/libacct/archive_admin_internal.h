#ifndef WARD_ACCT_ARCHIVE_ADMIN_INTERNAL_H
#define WARD_ACCT_ARCHIVE_ADMIN_INTERNAL_H
#include "archive_admin.h"
#include "domain_state.h"

/* Internal and synchronous. Both adapters freeze all inputs before the
 * first monitor call. Prepare may only construct a disposable candidate.
 * The domain rechecks the complete grant before the sole decision. */
typedef struct ac_admin_job {
    const ac_archive_admin_access *access;
    size_t count;
    uint64_t request, until;
    void *context;
    acct_rc (*prepare)(acct_domain *d, struct ac_admin_job *job);
    ac_image *candidate;
    size_t changes, exceptions;
    ac_dispatch_result edit;
} ac_admin_job;

acct_rc ac_admin_execute(const ac_dispatch_profile *profile, ac_admin_job *job,
                         ac_archive_admin_result *out);
int ac_admin_owner(ac_owner x, ac_owner y);
int ac_admin_unique_group(const ac_image *image, ac_span target, ac_scratch *scratch);
acct_rc ac_admin_advance(ac_id_map *expected, ac_span name, int lock);
#endif
