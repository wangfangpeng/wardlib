#ifndef WARD_ACCT_ARCHIVE_ADMIN_H
#define WARD_ACCT_ARCHIVE_ADMIN_H

#include "dispatch.h"

/* Trusted, operation-specific projection. The name is an additional
 * constraint. A group has a GID and zero owner, a user also needs the
 * stable owner for this epoch. All times use the domain clock. */
typedef struct {
    ac_domain key;
    ac_owner owner;
    ac_span target;
    uint64_t epoch, config, grant, session, service, issued, expires;
    uint32_t identity;
    acct_scope purpose;
} ac_archive_admin_access;

typedef struct {
    ac_dispatch_result edit;
    ac_span notice; /* static import warning only */
    int exit_code;  /* -1 means there is no attributable command result. */
} ac_archive_admin_result;

/* These private mask bits are rejected by the ordinary dispatcher. */
uint32_t ac_admin_mask(acct_scope purpose);

/* HOST marker operations only, over the archive's inert test labels.
 * An authorized no-op has edit.unchanged=1 and no issued ID or receipt.
 * A delivered ID is queryable by ac_dispatch_lookup, never resubmitted. */
acct_rc ac_archive_admin_run(const ac_dispatch_profile *profile,
                             const ac_archive_admin_access *access, const ac_span *argv,
                             size_t argc, uint64_t request, uint64_t until,
                             ac_archive_admin_result *out);
#endif
